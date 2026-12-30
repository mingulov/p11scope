// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// ---- a learned file is known by its stamp, not by its number ----

/// Sends the engine one file as the drain would and lets it act on it.
fn learn_through_the_drain(engine: &mut Engine, library: &Path) {
    let file = std::fs::File::open(library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let _drain_alive = hand_candidate(
        engine,
        crate::fanotify::LearnedCandidate {
            loader_exe: None,
            ..learned_candidate(file, stamp, library)
        },
    );
    engine.service_learned_files();
}

/// Past the coarsest step of the clock that stamps local files.
fn let_the_change_time_move() {
    std::thread::sleep(std::time::Duration::from_millis(30));
}

/// In module-only mode the drain's files are not staged: only listed
/// files get hooks, and the capture searches nothing.
#[test]
fn an_unlisted_file_is_not_learned_in_module_only() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine
        .inputs
        .set_module_only(std::slice::from_ref(&library));
    learn_through_the_drain(&mut engine, &library);
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    assert!(engine.publish.plan().slots.is_empty());
}

/// A settled file that nothing holds can lose its number to another file. Here
/// the content changes under one number, which looks the same from the engine.
#[test]
fn a_number_that_names_another_file_now_is_learned() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let provider = fixture._dir.path().join("seed-provider.so");
    let library = fixture._dir.path().join("late-provider.so");
    std::fs::write(&library, b"not an ELF provider at all").unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    learn_through_the_drain(&mut engine, &library);
    assert_eq!(engine.learned_staged_files_for_test(), 0, "refused");
    let_the_change_time_move();
    std::fs::write(&library, std::fs::read(&provider).unwrap()).unwrap();
    learn_through_the_drain(&mut engine, &library);
    assert_eq!(engine.learned_staged_files_for_test(), 1);
}

/// The pin table takes a second staging of a file it holds, under another
/// change time, for a contradiction and drops the library.
#[test]
fn a_held_library_whose_metadata_changed_is_not_staged_again() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    learn_through_the_drain(&mut engine, &library);
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    let held = engine.inputs.pinned_totals();
    let published = engine.publish.pinned().pinned().count();
    let skips = engine.publish.counters.object_skips.len();
    assert!(held.0 > 0 && published > 0);

    let_the_change_time_move();
    let permissions = std::fs::metadata(&library).unwrap().permissions();
    std::fs::set_permissions(&library, permissions).unwrap();
    learn_through_the_drain(&mut engine, &library);

    assert_eq!(engine.inputs.pinned_totals(), held);
    assert_eq!(engine.publish.pinned().pinned().count(), published);
    assert_eq!(engine.publish.counters.object_skips.len(), skips);
    assert_eq!(engine.learned_staged_files_for_test(), 1);
}
