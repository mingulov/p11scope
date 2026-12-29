//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Providers whose table has a function of another library. The file names it
//! without its place; a process shows all of the table.
use super::file_read_tables::{hooks, learned, named_in_advance, rows, scan, system_engine};
use super::*;
use crate::discovery::scan::IN_ANOTHER_LIBRARY_REASON;
use crate::test_support::half_loaded::HalfLoadable;
use std::path::Path;

/// What the plan and the lasting report say of the provider: the functions of
/// each table, and how many functions are said to be missing.
#[derive(Debug, PartialEq)]
struct Told {
    planned: Vec<usize>,
    reported: Vec<usize>,
    missing: [usize; 2],
}

fn told(engine: &Engine, files: &HalfLoadable) -> Told {
    let path = files.provider.to_string_lossy();
    let modules = engine.publish.plan.modules.iter();
    let planned = modules.filter(|module| module.path == path);
    let tables = planned.clone().flat_map(|module| &module.tables);
    let history = engine.publish.capture_facts().visible_history();
    // A look with the scope of the whole machine also reads the programs of
    // other tests: only what is said of this file counts.
    let ours = |module: plan::ModuleId| {
        let known = history.modules.get(&module);
        known.is_some_and(|known| known.path == path)
    };
    let listed = history.tables.iter();
    let listed = listed.filter(|(table, _)| ours(table.module()));
    let skips = history.skips.iter();
    let skips = skips.filter(|(skip, _)| ours(skip.module()));
    let open = |it: &&Skipped| it.reason == IN_ANOTHER_LIBRARY_REASON;
    let gaps = planned.flat_map(|module| &module.skipped).filter(open);
    Told {
        planned: tables.map(|table| table.entries).collect(),
        reported: listed.map(|(_, table)| table.entries).collect(),
        missing: [
            gaps.count(),
            skips.map(|(_, skip)| skip).filter(open).count(),
        ],
    }
}

/// How many hooks of the provider read arguments.
fn reading(engine: &Engine, files: &HalfLoadable) -> usize {
    let path = files.provider.to_string_lossy();
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    slots
        .filter(|slot| plan.is_active(slot.index) && slot.object_path == path)
        .filter(|slot| slot.descriptor_index != 0)
        .count()
}

/// How many functions of the library this provider is linked with are hooked.
fn hooked_elsewhere(engine: &Engine, files: &HalfLoadable) -> usize {
    let theirs = files.theirs();
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter();
    slots
        .filter(|slot| plan.is_active(slot.index) && Path::new(&slot.object_path) == theirs)
        .count()
}

/// Another program with another provider, alive beside the test as the
/// programs of other tests are. Nothing of it may count.
struct Bystander {
    _process: LazyLoader,
    _dir: tempfile::TempDir,
    _files: HalfLoadable,
}

fn bystander() -> Bystander {
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN", "-DWITH_A_HOLE"]);
    let dir = tempfile::tempdir().unwrap();
    let mut process = LazyLoader::spawn(dir.path(), &files.provider);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    Bystander {
        _process: process,
        _dir: dir,
        _files: files,
    }
}

/// Shows a process with the provider to the engine.
fn show(engine: &mut Engine, session: &mut ScriptedSession, files: &HalfLoadable) -> LazyLoader {
    let process = show_alone(engine, session, files);
    // A later look of a capture reads every program of the machine, the
    // bystander too. On a busy machine it can come during any of the steps.
    refresh_inventory_with(engine, session);
    apply_ordinary_batch(engine, session, Vec::new()).unwrap();
    process
}

/// The same, and the engine knows no other program: hooks stay for one that it
/// cannot read, and the programs of other tests start and end all the time.
fn show_alone(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    files: &HalfLoadable,
) -> LazyLoader {
    let dir = tempfile::tempdir().unwrap();
    let mut process = LazyLoader::spawn(dir.path(), &files.provider);
    process.send(b'L');
    process.wait_for(b"P11SCOPE_LAZY loaded\n");
    scan(engine, session, process.pid(), files);
    process
}

/// The functions of the file are hooked at once. The one of the other library is
/// a gap until a process shows it, and none after that, also when the process
/// is gone.
#[test]
fn a_learned_table_with_a_foreign_function_has_its_others() {
    let _other = bystander();
    for more in [&["-DTHEIR_SIGN"][..], &["-DTHEIR_SIGN", "-DINTERFACE"]] {
        let files = HalfLoadable::linked_with_another(more);
        let (mut engine, mut session) = learned(&files);
        let from_file = hooks(&engine, &files);
        assert_eq!(from_file.len(), 67 + more.len() - 1);
        assert_eq!(hooked_elsewhere(&engine, &files), 0);
        let open = Told {
            planned: vec![67],
            reported: vec![67],
            missing: [1; 2],
        };
        assert_eq!(told(&engine, &files), open);
        assert_eq!(engine.learn.table_scans_asked(), [0]);

        let process = show(&mut engine, &mut session, &files);
        let whole = Told {
            planned: vec![68],
            reported: vec![68],
            missing: [0; 2],
        };
        assert_eq!(told(&engine, &files), whole);
        assert_eq!(hooked_elsewhere(&engine, &files), 1);
        assert_eq!(hooks(&engine, &files), from_file);

        drop(process);
        let (nobody, _dir) = engine_over_cgroup_naming(&[]);
        engine.inputs.scope = nobody.inputs.scope.clone();
        for _ in 0..12 {
            refresh_inventory_with(&mut engine, &mut session);
            apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        }
        assert!(engine.view_table.views().is_empty(), "the process is gone");
        let after = told(&engine, &files);
        assert_eq!((after.reported, after.missing[1]), (vec![68], 0));
        assert_eq!(hooks(&engine, &files), from_file);
        engine.shutdown_file_learning();
        assert!(!rows(&engine)[2]);
    }
}

/// The table behind the open one has a hole and so as many functions as that.
/// Each of the two is told once, also when a process completes the first.
#[test]
fn a_table_behind_a_completed_one_is_told_once() {
    let _other = bystander();
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN", "-DWITH_A_HOLE"]);
    let (mut engine, mut session) = learned(&files);
    assert_eq!(told(&engine, &files).reported, [67, 67]);
    let _process = show(&mut engine, &mut session, &files);
    assert_eq!(told(&engine, &files).reported, [67, 68]);
}

/// With a getter of another library in the table only a process can prove the
/// table. Its functions must not be hooked for counting before: such a hook
/// never starts to read arguments.
#[test]
fn a_table_with_a_foreign_getter_keeps_its_mechanisms() {
    let _other = bystander();
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_GETTER", "-DINTERFACE"]);
    let mut living = system_engine();
    let mut session = ScriptedSession::default();
    let _process = show(&mut living, &mut session, &files);
    let expected = reading(&living, &files);
    assert!(expected > 50, "{expected}");

    let (mut engine, mut session) = learned(&files);
    assert_eq!(hooks(&engine, &files).len(), 1, "its exported getter");
    let _process = show(&mut engine, &mut session, &files);
    assert_eq!(reading(&engine, &files), expected);
    assert_eq!(told(&engine, &files), told(&living, &files));
}

/// The same for a file that is named in advance, when a plan is built from the
/// start. All functions of the file are still hooked before the capture.
#[test]
fn a_named_file_with_a_foreign_function_is_completed_by_a_process() {
    let _other = bystander();
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
    let mut engine = named_in_advance(&files);
    let before = told(&engine, &files);
    assert_eq!((before.planned, before.missing[0]), (vec![67], 1));
    let mut other = system_engine();
    let process = show(&mut other, &mut ScriptedSession::default(), &files);
    let path = files.provider.to_string_lossy();
    let mut rows = other.publish.modules.iter().map(|it| it.scanned.clone());
    let row = rows.find(|row| row.path == path).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let pins = crate::discovery::identity::pin_scanned_objects(
        process.pid(),
        std::slice::from_ref(&row),
        &mut budget,
    );
    engine.seed_scan_input_for_test(vec![row], pins.unwrap().0);
    rebuild_discovered(&mut engine).unwrap();
    let after = told(&engine, &files);
    assert_eq!((after.planned, after.missing[0]), (vec![68], 0));
    let modules = &engine.publish.plan.modules;
    let module = modules.iter().find(|module| module.path == path).unwrap();
    let watch = engine.prearm_watch.watches().get(module.object).unwrap();
    assert_eq!(watch.declared().len(), 67);
}

/// The row of a process that completed the table is kept after the process. It
/// goes when the file of the other library is rejected, and the file's own
/// reading is there again: the provider does not lose its hooks.
#[test]
fn a_dropped_row_of_a_process_leaves_the_file_its_table() {
    let _other = bystander();
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
    let mut engine = named_in_advance(&files);
    let mut other = system_engine();
    let process = show(&mut other, &mut ScriptedSession::default(), &files);
    let path = files.provider.to_string_lossy();
    let mut rows = other.publish.modules.iter().map(|it| it.scanned.clone());
    let mut row = rows.find(|row| row.path == path).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let pins = crate::discovery::identity::pin_scanned_objects(
        process.pid(),
        std::slice::from_ref(&row),
        &mut budget,
    );
    engine.seed_scan_input_for_test(vec![row.clone()], pins.unwrap().0);
    rebuild_discovered(&mut engine).unwrap();
    assert_eq!(told(&engine, &files).planned, vec![68]);

    let mut entries = row.tables.iter().flat_map(|table| &table.entries);
    let theirs = entries
        .find(|entry| entry.object != row.key)
        .unwrap()
        .object;
    let mut pinned = engine.publish.pinned.clone();
    pinned.reject_key_for_test(theirs);
    row.view = Engine::CARRIED_VIEW_ID;
    let none = BTreeSet::new();
    let candidate = engine
        .live_candidate_with_pending(
            pinned,
            vec![row],
            Vec::new(),
            None,
            &none,
            &none,
            &none,
            None,
        )
        .unwrap();
    let modules = candidate.plan.modules.iter();
    let tables = modules
        .filter(|module| module.path == path)
        .flat_map(|module| &module.tables);
    assert_eq!(tables.map(|table| table.entries).collect::<Vec<_>>(), [67]);
}

/// A reading of a process can get fewer of the functions of a table than
/// another one. It is the same table at the same place, and listed once.
#[test]
fn a_table_read_with_fewer_functions_is_not_listed_again() {
    let _other = bystander();
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
    let mut engine = named_in_advance(&files);
    let mut other = system_engine();
    let process = show(&mut other, &mut ScriptedSession::default(), &files);
    let path = files.provider.to_string_lossy();
    let mut rows = other.publish.modules.iter().map(|it| it.scanned.clone());
    let row = rows.find(|row| row.path == path).unwrap();
    let mut short = row.clone();
    for _ in 0..2 {
        let entry = short.tables[0].entries.remove(1);
        short.tables[0].unpinned.push(Skipped {
            subject: entry.name.to_string(),
            reason: "not usable".into(),
        });
    }
    let mut budget = CaptureWorkBudget::default();
    let mut listed = Vec::new();
    for reading in [short.clone(), row, short] {
        let pins = crate::discovery::identity::pin_scanned_objects(
            process.pid(),
            std::slice::from_ref(&reading),
            &mut budget,
        );
        engine.seed_scan_input_for_test(vec![reading], pins.unwrap().0);
        rebuild_discovered(&mut engine).unwrap();
        engine.publish_current_capture_facts().unwrap();
        listed.push(told(&engine, &files).reported);
    }
    assert_eq!(listed, [vec![67], vec![68], vec![68]]);
}

/// An old list that calls itself 3.2, as some builds of SoftHSM have it, ends
/// after its 68 functions. What stands behind it is no getter of the list, and
/// the file tells the whole list.
#[test]
fn words_behind_an_old_list_do_not_belong_to_it() {
    // The data ends soon after it, or goes on.
    for more in [
        &["-DWORDS_BEHIND", "-DINTERFACE"][..],
        &["-DWORDS_BEHIND", "-DINTERFACE", "-DMANY_MORE"],
    ] {
        let files = HalfLoadable::linked_with_another(more);
        let mut living = system_engine();
        let mut session = ScriptedSession::default();
        let _process = show(&mut living, &mut session, &files);
        let expected = reading(&living, &files);
        assert!(expected > 50, "{expected}");
        let (engine, _) = learned(&files);
        assert_eq!(told(&engine, &files).planned, [68], "{more:?}");
        assert_eq!(reading(&engine, &files), expected, "{more:?}");
    }
}

/// Behind the list stands one function, and then the data ends. What a process
/// sees after that is not known, also where the memory goes on for a word. The
/// list keeps its functions, and nobody says that it ends there.
#[test]
fn an_unknown_word_behind_an_old_list_proves_nothing() {
    // The data itself can rule out a longer list, also where the file gives it
    // whole.
    for (words, rest, is_known) in [
        ("-DWORDS_BEHIND", "-nostartfiles", true),
        ("-DWORDS_BEHIND", "-g", true),
        ("-DONE_WORD_BEHIND", "-nostartfiles", false),
        ("-DONE_WORD_BEHIND", "-g", false),
    ] {
        let files = HalfLoadable::linked_with_another(&[words, "-DINTERFACE", rest]);
        let (engine, _) = learned(&files);
        let case = format!("{words} {rest}");
        assert_eq!(told(&engine, &files).planned, [68], "{case}");
        assert_eq!(reading(&engine, &files) > 50, is_known, "{case}");
    }
}

/// The only process that showed the table ends. Another one loaded the file
/// after that and was not scanned since: its calls need the hooks. What was
/// read from the file is no user of it. Without the other process they go.
#[test]
fn hooks_stay_while_an_unread_program_has_the_file() {
    for has_other in [true, false] {
        // The process shows one function more than the file.
        let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
        let (mut engine, mut session) = learned(&files);
        let first = show_alone(&mut engine, &mut session, &files);
        let mut views = engine.view_table.views.iter();
        let ended = views.find(|view| view.pid() == first.pid()).unwrap().id();
        assert_eq!(told(&engine, &files).planned, [68]);
        assert_eq!(hooked_elsewhere(&engine, &files), 1);

        let dir = tempfile::tempdir().unwrap();
        let mut other = LazyLoader::spawn(dir.path(), &files.provider);
        if has_other {
            other.send(b'L');
            other.wait_for(b"P11SCOPE_LAZY loaded\n");
        }
        let id = engine.allocate_view_id().unwrap();
        let view = ProcessView::open(id, other.pid()).unwrap();
        engine.view_table.views.push(view);

        drop(first);
        engine.view_table.views.retain(|view| view.id() != ended);
        let candidate = engine
            .conservative_candidate(&BTreeSet::from([ended]), &BTreeSet::new())
            .unwrap();
        let lost = candidate.delta.retire.len() + candidate.delta.replace.len();
        assert_eq!(lost == 0, has_other, "{lost} hooks were taken off");
    }
}

/// Only a program showed the function of the other library, and it is proved to
/// have ended: nobody can call into the hook that goes with it, so no calls can
/// be missing. The library itself keeps its row from the file, which is no
/// program that could still call.
#[test]
fn a_hook_that_goes_with_the_last_program_loses_no_calls() {
    let files = HalfLoadable::linked_with_another(&["-DTHEIR_SIGN"]);
    let (mut engine, mut session) = learned(&files);
    let process = show_alone(&mut engine, &mut session, &files);
    assert_eq!(hooked_elsewhere(&engine, &files), 1);
    for slot in &engine.publish.plan.slots {
        session.scripted_stamps.insert(slot.index, 1);
    }
    let mut views = engine.view_table.views.iter();
    let view = views.find(|view| view.pid() == process.pid()).unwrap().id();
    drop(process);
    let mut pending = PendingViewRetirements::new();
    engine.queue_retirement(view, RetirementCause::ExpectedRemoval, &mut pending);
    engine
        .process_discovery_records(
            &mut session,
            &mut Vec::new(),
            &mut pending,
            &mut true,
            &mut |_: &mut dyn EngineSession| Ok((Vec::new(), 0)),
            &mut PauseClosure::new(true),
        )
        .unwrap();
    assert_eq!(hooked_elsewhere(&engine, &files), 0, "the hook is gone");
    assert!(!engine.coverage_retire_parked().is_empty());
    let lost = engine.coverage_retire_windows();
    assert!(lost.is_empty(), "calls can be missing: {lost:?}");
}
