// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A program without a hook on its loader: what it loaded after the last look
//! is not known, and the capture says so.

use super::*;
use p11scope_unseen::{ENDED_PROGRAMS_SUBJECT, LOADED_LAST_SUBJECT, UNCHECKED_SUBJECT};

/// A group capture, or one of the whole system.
fn group() -> Scope {
    Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    }
}

/// A capture that has one program, this test.
fn engine_with_own_program(scope: Scope) -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = scope;
    engine.view_table.ids.set_next(1);
    let view =
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).expect("own view opens");
    engine.view_table.views.push(view);
    engine
}

fn rows(engine: &Engine) -> Vec<&str> {
    let skipped = engine.publish.plan().skipped.iter();
    skipped.map(|row| row.subject.as_str()).collect()
}

/// The program has no library, so its loader gets no hook. It runs at the end
/// and was never read, so nothing says what it loaded. The twins: it was read
/// and maps nothing new, or its loader was hooked after all.
#[test]
fn a_running_program_without_a_loader_hook_is_named_unless_nothing_is_new() {
    for (read, hooked, wanted) in [
        (false, false, vec![UNCHECKED_SUBJECT]),
        (true, false, vec![]),
        (false, true, vec![]),
    ] {
        let mut engine = engine_with_own_program(group());
        assert!(engine.loader_arming_gated(ProcessViewId::for_test(0)));
        if read {
            engine.view_table.views[0].note_mapped_libraries();
        }
        if hooked {
            engine.view_table.views[0].set_left_unhooked(false);
        }
        engine.name_last_look();
        assert_eq!(rows(&engine), wanted, "read {read}, hooked {hooked}");
    }
}

/// One that ended: what it loaded after the last look is not known either, in a
/// group or on the whole system. The twin had its hook.
#[test]
fn an_ended_program_without_a_loader_hook_is_named() {
    for (scope, hooked, wanted) in [
        (group(), false, vec![ENDED_PROGRAMS_SUBJECT]),
        (Scope::System, false, vec![ENDED_PROGRAMS_SUBJECT]),
        (group(), true, vec![]),
        (Scope::System, true, vec![]),
    ] {
        let mut engine = engine_with_own_program(scope);
        let sleeper = SettledChild::spawn();
        let view = ProcessView::open(ProcessViewId::for_test(1), sleeper.id())
            .expect("sleeper view opens");
        view.note_mapped_libraries();
        engine.view_table.views[0].note_mapped_libraries();
        engine.view_table.views.push(view);
        assert!(engine.loader_arming_gated(ProcessViewId::for_test(1)));
        if hooked {
            engine.view_table.views[1].set_left_unhooked(false);
        }
        // Ends it and collects it.
        drop(sleeper);
        engine.name_last_look();
        assert_eq!(rows(&engine), wanted, "hooked {hooked}");
        assert!(!rows(&engine).contains(&LOADED_LAST_SUBJECT));
    }
}

/// The rows keep their words in the public report, and no other text passes
/// under their names.
#[test]
fn the_rows_of_the_last_look_are_published_as_they_are() {
    for (subject, reason) in p11scope_unseen::last_look_rows(3, 1, 2) {
        let skip = |reason: &str| {
            crate::render::capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: reason.into(),
            })
        };
        let out = skip(&reason);
        assert_eq!((out.name.as_str(), &out.reason), (subject, &reason));
        let written = serde_json::to_value(&out).unwrap();
        let programs = written["programs"].as_u64().unwrap();
        assert!(reason.contains(&format!("{programs} ")), "{written}");
        assert_eq!(skip("something else").reason, DISCOVERY_UNAVAILABLE);
    }
}

/// A library loaded during the capture, used and unloaded, has left the plan.
/// Its row still says that a program could use it before it was hooked, unless
/// every program stood still for the hooks or the scan never found it late.
#[test]
fn a_library_that_left_the_plan_keeps_what_was_seen_of_it() {
    use crate::render::{EarlyUse, UnobservedReason, UnobservedWindow};
    let late = || {
        Some(vec![UnobservedWindow {
            start_ns: 100,
            end_ns: 200,
            reason: UnobservedReason::LateDiscovery,
        }])
    };
    for (held, windows, wanted) in [
        (false, late(), EarlyUse::BeforeHooks),
        (true, late(), EarlyUse::Nothing),
        (false, Some(Vec::new()), EarlyUse::Nothing),
    ] {
        let mut engine = Engine::empty();
        let mut row = merged_module(vec!["scan"]);
        row.unobserved_windows = windows;
        engine.publish.discovery.modules.push(row);
        let learned = engine.learn.staged_pairs();
        let seen = crate::discovery::engine::publish::SeenUse {
            begins_ns: Some(100),
            went_on: engine.learn.used_early(),
            never_hooked: engine.learn.never_hooked(),
            learned: &learned,
            programs_are_held: held,
        };
        (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
        let early = engine.publish.discovery.modules[0].early_use;
        assert_eq!(early, wanted, "held {held}");
    }
}

/// A program that uses a library late, then unloads it before the end: its row
/// left the plan but stays in the report. The word is partial, never complete
/// while its calls are missing.
#[test]
fn a_program_that_uses_a_library_late_then_unloads_it_before_the_end() {
    use crate::render::{EarlyUse, UnobservedReason, UnobservedWindow};

    // A scan found it late: the row itself says partial with the sentence.
    let mut engine = Engine::empty();
    let mut row = merged_module(vec!["scan"]);
    row.unobserved_windows = Some(vec![UnobservedWindow {
        start_ns: 100,
        end_ns: 200,
        reason: UnobservedReason::LateDiscovery,
    }]);
    engine.publish.discovery.modules.push(row);
    let learned = engine.learn.staged_pairs();
    let seen = crate::discovery::engine::publish::SeenUse {
        begins_ns: Some(100),
        went_on: engine.learn.used_early(),
        never_hooked: engine.learn.never_hooked(),
        learned: &learned,
        programs_are_held: false,
    };
    (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    told.verdict();
    assert_eq!(
        engine.publish.discovery.modules[0].early_use,
        EarlyUse::BeforeHooks
    );
    assert_eq!(told.completeness, "PARTIAL");
    assert!(crate::render::early_calls_line(&told).is_some());

    // The program went on with a learned file that left no late-scan trace:
    // the row keeps no sentence (known loss), but the learned-file gap that a
    // real capture files beside it keeps the word partial.
    let mut engine = Engine::empty();
    let mut row = merged_module(vec!["scan"]);
    row.unobserved_windows = None;
    engine.publish.discovery.modules.push(row);
    let learned = engine.learn.staged_pairs();
    let seen = crate::discovery::engine::publish::SeenUse {
        begins_ns: Some(100),
        went_on: engine.learn.used_early(),
        never_hooked: engine.learn.never_hooked(),
        learned: &learned,
        programs_are_held: false,
    };
    (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
    assert_eq!(
        engine.publish.discovery.modules[0].early_use,
        EarlyUse::Nothing,
        "the sentence is lost"
    );
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    told.skipped.push(crate::render::SkippedOut {
        name: crate::render::LEARNED_SKIP_SUBJECT.into(),
        reason: crate::report_reasons::LEARNED_FIRST_RUN_REASON.into(),
    });
    told.verdict();
    assert_eq!(told.completeness, "PARTIAL");
    assert!(crate::render::early_calls_line(&told).is_none());
}
