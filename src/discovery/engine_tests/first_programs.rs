//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The arming of the first programs, in both ways: the program that `run`
//! holds before its exec, and one that runs already.

use super::*;

/// A program held like the one of `run`, and the engine of its capture.
fn held_program() -> (LoadedSeedProvider, OwnedChild, Engine) {
    let (fixture, _, _, _) = loaded_seed_provider();
    let dir = fixture._dir.path();
    let child = OwnedChild::spawn(
        dir.join("seed-runner").into_os_string(),
        vec![dir.join("seed-provider.so").into_os_string()],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.ids.set_next(1);
    engine
        .view_table
        .views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    engine.owned_run.begin(child.pid());
    (fixture, child, engine)
}

fn scripted() -> ScriptedSession {
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    session
}

fn arming_gaps(engine: &Engine) -> Vec<String> {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == INITIAL_ARMING_SUBJECT)
        .map(|skip| skip.reason.clone())
        .collect()
}

/// The program of `run` has its loader hook when the start returns, so
/// nothing can release it earlier.
#[test]
fn a_held_program_is_armed_inside_the_start() {
    let (_fixture, child, mut engine) = held_program();
    let mut session = scripted();
    engine.finish_start(&mut session, Some(&child)).unwrap();
    assert_eq!(session.dynamic_loader_attach_calls, 1);
    assert!(!engine.loader.initial_arming_pending, "nothing is left");
    assert!(engine.owned_run.owned_initial_exec.is_some());
    assert!(arming_gaps(&engine).is_empty());
}

/// Programs that run already are armed after the start.
#[test]
fn a_running_program_is_armed_after_the_start() {
    let (_fixture, _child, mut engine) = held_program();
    let mut session = scripted();
    engine.finish_start(&mut session, None).unwrap();
    assert_eq!(session.dynamic_loader_attach_calls, 0);
    assert!(engine.loader.initial_arming_pending);
}

/// Nothing is left to observe, so `run` ends with the reason.
#[test]
fn a_held_program_that_is_gone_ends_the_start() {
    let (_fixture, mut child, mut engine) = held_program();
    child.terminate_and_reap().unwrap();
    let error = engine
        .finish_start(&mut scripted(), Some(&child))
        .expect_err("the program is gone");
    assert!(format!("{error:#}").contains("not retained"), "{error:#}");
}

/// Another program than the one checked must not be released.
#[test]
fn a_held_program_whose_file_changed_ends_the_start() {
    let (fixture, child, mut engine) = held_program();
    let runner = fixture._dir.path().join("seed-runner");
    let kept = fixture._dir.path().join("seed-runner-kept");
    std::fs::rename(&runner, &kept).unwrap();
    std::fs::copy(&kept, &runner).unwrap();
    let error = engine
        .finish_start(&mut scripted(), Some(&child))
        .expect_err("the file changed");
    assert!(format!("{error:#}").contains("changed before"), "{error:#}");
}

/// Without its banks a counter session counts nothing at all.
#[test]
fn refused_counter_banks_end_the_start_in_both_ways() {
    for held in [true, false] {
        let (_fixture, child, mut engine) = held_program();
        (engine.publish.plan, engine.publish.pinned) = plan_with_pins(1, 0);
        let mut session = scripted();
        session.capture_policy = Some(CapturePolicy::Counter(CounterMode::Counts));
        assert!(
            engine
                .finish_start(&mut session, held.then_some(&child))
                .is_err(),
            "held {held}"
        );
        assert_eq!(session.staged_counter_calls, [1], "held {held}");
        assert_eq!(session.dynamic_loader_attach_calls, 0, "held {held}");
    }
}
