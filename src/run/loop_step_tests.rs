//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The steps both capture loops run, driven over a scripted session.

use super::capture_common::arm_around_ready;
use super::*;
use crate::discovery::engine::session_fixture::ScriptedSession;
use std::cell::RefCell;

const VIEWS: u32 = 3;

fn one_slot_plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    }])
}

/// What one run of the arming step did: the loader arms made when each
/// `capturing:` line and the `armed` work ran, in order.
struct Armed {
    order: Vec<(&'static str, usize)>,
    engine: Engine,
    state: semantics::State,
    tracer: trace::Tracer,
}

fn arm(
    scope: &Scope,
    owned_run: bool,
    interrupted: &SignalState,
    duration: Option<Duration>,
) -> Armed {
    let empty = crate::plan::AttachPlan::from_slots(Vec::new());
    let mut state = semantics::State::new(&empty);
    let mut tracer = trace::Tracer::new(&empty);
    let mut engine = Engine::arming_pending_for_test(VIEWS, one_slot_plan());
    let mut session = ScriptedSession::default();
    let order = RefCell::new(Vec::new());
    arm_around_ready(
        &mut engine,
        &mut session,
        scope,
        owned_run,
        &mut state,
        Some(&mut tracer),
        interrupted,
        duration,
        crate::clock::now(),
        |session| {
            order
                .borrow_mut()
                .push(("ready", session.dynamic_loader_attach_calls));
        },
        |_, session| {
            order
                .borrow_mut()
                .push(("armed", session.dynamic_loader_attach_calls));
        },
    )
    .expect("the arming runs");
    Armed {
        order: order.into_inner(),
        engine,
        state,
        tracer,
    }
}

/// A workload released by the `capturing:` line under `--pid` is counted from
/// its first call: every view is armed before the line. Wide scopes print the
/// line first and arm after it.
#[test]
fn a_pid_capture_is_armed_before_its_ready_line_and_a_wide_one_after() {
    let all = VIEWS as usize;
    let own = Scope::Pid(std::process::id());
    let pid = arm(&own, false, &SignalState::new(), None);
    assert_eq!(pid.order, [("armed", all), ("ready", all)]);
    let wide = arm(&Scope::System, false, &SignalState::new(), None);
    assert_eq!(wide.order, [("ready", 0), ("armed", all)]);
    // An owned run's scope is its run cgroup, and its command starts at once.
    let run_cgroup = Scope::Cgroup {
        id: 1,
        path: "/run-cgroup".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    let owned = arm(&run_cgroup, true, &SignalState::new(), None);
    assert_eq!(owned.order, [("armed", all), ("ready", all)]);
}

/// Ctrl-C or a `--duration` that has run out ends the arming: a short capture
/// is not spent inside it, and the report names what stayed unarmed.
#[test]
fn a_stop_signal_or_a_spent_duration_ends_the_arming_early() {
    let signalled = SignalState::new();
    signalled.observe(libc::SIGINT);
    for (what, interrupted, duration) in [
        ("signal", &signalled, None),
        ("duration", &SignalState::new(), Some(Duration::ZERO)),
    ] {
        let own = Scope::Pid(std::process::id());
        let run = arm(&own, false, interrupted, duration);
        assert_eq!(run.engine.loader_arms(), 0, "{what}");
        assert!(
            run.engine
                .object_skips_for_test()
                .iter()
                .any(|skip| skip.subject == "initial loader arming"),
            "{what}: the unarmed views are a named gap"
        );
    }
}

/// The arming's cleanup pass can change the plan with no plan-changed tick:
/// the decoder state and the tracer read it again after the arming.
#[test]
fn the_state_and_the_tracer_read_the_plan_again_after_the_arming() {
    let run = arm(&Scope::System, false, &SignalState::new(), None);
    assert!(run.state.knows_slot(0), "the decoder state");
    assert!(run.tracer.knows_slot(0), "the tracer");
}
