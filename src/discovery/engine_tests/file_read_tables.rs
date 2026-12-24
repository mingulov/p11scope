//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Providers that export only their getters, learned while no process has
//! them any more: their tables are read from the file.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};

/// The hooked places of the only provider with their names.
fn hooks(engine: &Engine) -> BTreeMap<u64, Vec<String>> {
    let plan = &engine.publish.plan;
    let slots = plan.slots.iter().filter(|slot| plan.is_active(slot.index));
    slots
        .map(|slot| (slot.file_offset, slot.names.to_vec()))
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
    let (learner, messages) = std::sync::mpsc::sync_channel(8);
    engine.set_learned_rx_for_test(messages);
    let file = std::fs::File::open(&files.provider).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let pid = 1_000_000_000;
    learner
        .send(crate::fanotify::LearnMsg::Load { dev, ino, pid })
        .unwrap();
    let candidate = crate::fanotify::LearnedCandidate {
        file,
        dev,
        ino,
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
    for _ in 0..2 {
        engine.service_learned_files();
    }
    let mut session = ScriptedSession::default();
    engine.apply_learned_staging(&mut session);
    (engine, session)
}

/// An engine that scanned a process with the file loaded.
fn scanned(files: &HalfLoadable) -> Engine {
    let mut process = files.start();
    process.fill_half();
    process.fill_half();
    let mut engine = system_engine();
    let view = ProcessView::open(ProcessViewId(0), process.pid()).unwrap();
    engine.view_table.views.push(view);
    engine.request_look(process.pid(), Some(1));
    let mut session = ScriptedSession::default();
    for _ in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        if !hooks(&engine).is_empty() {
            break;
        }
    }
    engine
}

/// The hooks that a scan of a living process plans. The getter's name also
/// comes from the exports of a file that is learned or named in advance.
fn hooks_of_a_living_process(files: &HalfLoadable) -> BTreeMap<u64, Vec<String>> {
    let mut hooks = hooks(&scanned(files));
    let mut getter = hooks.last_entry().unwrap();
    getter.insert(vec!["C_GetFunctionList".into()]);
    hooks
}

#[test]
fn a_learned_file_gets_the_hooks_that_a_living_process_gives() {
    let files = HalfLoadable::new(Symbols::None);
    let (mut engine, mut session) = learned(&files);
    let now = hooks(&engine);
    assert_eq!(now.len(), 68);
    assert_eq!(now, hooks_of_a_living_process(&files));
    // They stay, and nothing is owed or said to be missing.
    for _ in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    }
    assert_eq!(hooks(&engine), now);
    assert!(engine.learn.table_scans_asked().is_empty());
    engine.shutdown_file_learning();
    assert!(!has_row(&engine, crate::render::LEARNED_TABLE_LATE_REASON));
    assert!(has_row(&engine, crate::render::LEARNED_FIRST_RUN_REASON));
}

#[test]
fn a_learned_table_with_a_symbol_is_still_owed() {
    let files = HalfLoadable::new(Symbols::InTheList);
    let (mut engine, _) = learned(&files);
    assert_eq!(hooks(&engine).len(), 1, "the exported getter alone");
    assert_eq!(engine.learn.table_scans_asked(), [0]);
    engine.shutdown_file_learning();
    assert!(has_row(&engine, crate::render::LEARNED_TABLE_LATE_REASON));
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
    assert_eq!(hooks(&engine), expected);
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
