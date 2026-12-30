//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The arming of the first programs, in both ways: the program that `run`
//! holds before its exec, and one that runs already. Each error on the way
//! has a test for both.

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

/// Runs the start in both ways after `spoil`, and wants a start that goes on
/// with one gap naming `reason`.
fn both_ways_go_on(reason: &str, spoil: impl Fn(&mut Engine, &mut ScriptedSession)) {
    for held in [true, false] {
        let (_fixture, child, mut engine) = held_program();
        let mut session = scripted();
        spoil(&mut engine, &mut session);
        let result = if held {
            engine.finish_start(&mut session, Some(&child))
        } else {
            engine
                .finish_start(&mut session, None)
                .and_then(|()| engine.complete_initial_arming(&mut session, &|| false))
        };
        assert!(result.is_ok(), "held {held}: the start ended: {result:?}");
        let gaps = arming_gaps(&engine);
        assert_eq!(gaps.len(), 1, "held {held}: {gaps:?}");
        assert!(gaps[0].contains(reason), "held {held}: {gaps:?}");
    }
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

#[test]
fn an_unreadable_ring_before_the_arming_is_a_gap() {
    both_ways_go_on("scripted ring error", |_, session| {
        session.failing_stage_calls.insert(1);
    });
}

#[test]
fn an_unreadable_ring_after_the_export_hooks_is_a_gap() {
    // A running program has one more reading, right after its own arming.
    for (held, call) in [(true, 2), (false, 3)] {
        let (_fixture, child, mut engine) = held_program();
        let mut session = scripted();
        session.failing_stage_calls.insert(call);
        let result = if held {
            engine.finish_start(&mut session, Some(&child))
        } else {
            engine
                .finish_start(&mut session, None)
                .and_then(|()| engine.complete_initial_arming(&mut session, &|| false))
        };
        assert!(result.is_ok(), "held {held}: the start ended: {result:?}");
        assert_eq!(session.stage_calls, call, "held {held}: the last reading");
        assert_eq!(arming_gaps(&engine), ["scripted ring error"], "held {held}");
        let armed = engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0));
        assert_eq!(armed.len(), 1, "held {held}: still armed");
    }
}

/// Another process of the capture is lost: applying the next records fails.
fn lose_another_process(engine: &mut Engine) {
    let other = ProcessViewId::for_test(1);
    engine.view_table.ids.set_next(2);
    engine
        .view_table
        .views
        .push(ProcessView::open(other, std::process::id()).unwrap());
    engine.retire.intend(other, RetirementCause::GenerationLost);
}

#[test]
fn an_error_in_the_first_records_is_a_gap() {
    both_ways_go_on(
        "the named process generation changed during live discovery",
        |engine, _| lose_another_process(engine),
    );
}

/// The look right after the release fails. Without a pause the run goes on
/// with a gap; with one the pause has to end first, so it gets the error.
#[test]
fn an_error_after_the_release_is_a_gap_unless_a_pause_waits() {
    use crate::discovery::pause::{PauseIo, PauseRevalidationOutcome, SessionPauseIo};
    for paused in [false, true] {
        let (_fixture, child, mut engine) = held_program();
        lose_another_process(&mut engine);
        let mut session = scripted();
        let no = || -> Result<bool, String> { Ok(false) };
        let looked = SessionPauseIo::new(&mut engine, &mut session, &child, &no, &no)
            .revalidate_after_release(paused);
        let named = engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "owned initial-set discovery"
                && skip.reason.contains("the named process generation changed")
        });
        if paused {
            assert!(looked.is_err());
        } else {
            assert!(
                matches!(looked, Ok(PauseRevalidationOutcome::Complete(outcome)) if !outcome.required_complete)
            );
        }
        assert_eq!(named, !paused);
    }
}

#[test]
fn a_failed_first_publication_is_a_gap() {
    both_ways_go_on("lost its source ordinals", |engine, _| {
        engine.inputs.manifest_ordinals.push(7);
    });
}

const HOOK_UNSET: &str = crate::report_reasons::LOADER_HOOK_UNSET_REASON;

/// The skip rows as the report has them.
fn public_rows(engine: &Engine) -> Vec<(String, String)> {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .map(crate::render::capture_skipped_out)
        .map(|row| (row.name, row.reason))
        .collect()
}

fn hook_unset_row() -> [(String, String); 1] {
    [("discovery subject".into(), HOOK_UNSET.into())]
}

/// The start goes on. A session that can set no hook any more ends the
/// arming there, so more than the hook may be missing.
#[test]
fn a_loader_hook_that_fails_is_a_gap() {
    both_ways_go_on(
        "dynamic loader attachment invariant failed",
        |_, session| {
            session.detach_failed = true;
            let _ = session.detach_dynamic_context(LoaderContextId::from_case_id(0));
        },
    );
    both_ways_go_on(HOOK_UNSET, |_, session| {
        session.detach_failed = true;
        let _ = session.detach_dynamic_context(LoaderContextId::from_case_id(0));
    });
}

/// The kernel refuses the one hook. The report says that calls may be
/// missing, in one row, also after the second try that follows the release.
#[test]
fn a_refused_loader_hook_says_that_calls_may_be_missing() {
    use crate::discovery::pause::{PauseIo, SessionPauseIo};
    for held in [true, false] {
        let (_fixture, mut child, mut engine) = held_program();
        let mut session = scripted();
        session.refuse_dynamic_loader = true;
        if held {
            engine.finish_start(&mut session, Some(&child)).unwrap();
            assert_eq!(public_rows(&engine), hook_unset_row());
            child.release().unwrap();
            assert!(child.revalidate_after_exec().unwrap(), "the file is right");
            let no = || -> Result<bool, String> { Ok(false) };
            SessionPauseIo::new(&mut engine, &mut session, &child, &no, &no)
                .revalidate_after_release(false)
                .unwrap();
        } else {
            engine.finish_start(&mut session, None).unwrap();
            engine
                .complete_initial_arming(&mut session, &|| false)
                .unwrap();
        }
        assert_eq!(public_rows(&engine), hook_unset_row(), "held {held}");
        assert_eq!(session.dynamic_loader_attach_calls, 0, "held {held}");
    }
}

/// A program that is no longer the checked one is named as that.
#[test]
fn a_file_replaced_after_the_release_keeps_its_own_cause() {
    use crate::discovery::pause::{PauseIo, SessionPauseIo};
    let (fixture, mut child, mut engine) = held_program();
    let mut session = scripted();
    engine.finish_start(&mut session, Some(&child)).unwrap();
    child.release().unwrap();
    let runner = fixture._dir.path().join("seed-runner");
    let kept = fixture._dir.path().join("seed-runner-kept");
    std::fs::rename(&runner, &kept).unwrap();
    std::fs::copy(&kept, &runner).unwrap();
    let no = || -> Result<bool, String> { Ok(false) };
    SessionPauseIo::new(&mut engine, &mut session, &child, &no, &no)
        .revalidate_after_release(false)
        .unwrap();
    assert!(
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("did not revalidate after exec"))
    );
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
        // The banks come before the arming: it reads the ring again, even
        // when it can set no hook.
        assert_eq!(session.stage_calls, 1, "held {held}");
    }
}
