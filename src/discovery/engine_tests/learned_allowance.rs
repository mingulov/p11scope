//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A learned file that meets a used-up pass allowance waits for the next one, and
//! one that is staged asks for a look at the programs that run already.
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
    engine.stage_learned_candidate(learned_candidate(file, stamp, &library));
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

/// A library that one program of a run brought in asks for a scan of the others.
/// Nothing happened to them, so their loader hooks stay: a hook that is taken away
/// and set again while the program runs makes a run that held every program partial.
#[test]
fn a_learned_file_leaves_the_loader_hooks_of_running_programs() {
    for event in [false, true] {
        let (fixture, _view, _module, _pins) = loaded_seed_provider();
        let library = fixture._dir.path().join("seed-provider.so");
        let sleeper = spawn_sleep();
        let pid = sleeper.pid();
        let (mut engine, _context) = Engine::armed_loader_context(pid);
        engine.inputs.scope = Scope::Cgroup {
            id: 7,
            path: "/".into(),
            dir: Arc::new(std::fs::File::open("/").unwrap()),
        };
        engine.owned_run.owned_run_pid = Some(pid);
        let view = engine.view_table.views()[0].id();
        if event {
            assert!(engine.request_refresh(pid, Some(1)));
        }
        let file = std::fs::File::open(&library).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
            run_learned: true,
            ..learned_candidate(file, stamp, &library)
        });
        assert_eq!(engine.learned_staged_files_for_test(), 1);
        assert!(
            engine.refresh_queue.contains_key(&pid),
            "it is scanned soon"
        );
        assert_eq!(
            engine.hooks_outlive_the_scan(view),
            !event,
            "only an event of its own (here {event}) renews the hooks"
        );
        sleeper.close();
    }
}
