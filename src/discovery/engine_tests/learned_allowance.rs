//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A learned file that meets a used-up pass allowance waits for the next one.
use super::*;

#[test]
fn a_used_up_allowance_does_not_refuse_a_learned_file_for_good() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.budget = CaptureWorkBudget::with_work_ceiling(1);
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        kernel: None,
        file,
        stamp,
        display_path: library.to_string_lossy().into_owned(),
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        run_learned: false,
        proving_retained: false,
        loader_pid: None,
    });
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    assert!(
        !engine
            .learn
            .learned_settled
            .contains_key(&stamp.numbers().into())
    );
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "nothing is lost yet: {:?}",
        engine.publish.counters.object_skips
    );
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 1);
}
