//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The steps both capture loops run, driven over a scripted session.

use super::capture_common::{
    arm_around_ready, arm_then_print_header, drain_terminal_discovery, finish_loop,
    finish_unquiesced_loop, k0_close_is_clean, terminal_discovery_outcome,
};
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
    arm_slowly(scope, owned_run, interrupted, duration, Duration::ZERO)
}

/// The first hook takes so long.
fn arm_slowly(
    scope: &Scope,
    owned_run: bool,
    interrupted: &SignalState,
    duration: Option<Duration>,
    first_hook: Duration,
) -> Armed {
    let _clock = crate::clock::posed::pose();
    let empty = crate::plan::AttachPlan::from_slots(Vec::new());
    let mut state = semantics::State::new(&empty);
    let mut tracer = trace::Tracer::new(&empty);
    let mut engine = Engine::arming_pending_for_test(VIEWS, one_slot_plan());
    let mut session = ScriptedSession::default();
    session.before_dynamic_loader_attach =
        Some(Box::new(move || crate::clock::posed::advance(first_hook)));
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
        |session| session.dynamic_loader_attach_calls,
        |hooks| order.borrow_mut().push(("ready", hooks)),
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

fn a_cgroup() -> Scope {
    Scope::Cgroup {
        id: 1,
        path: "/run-cgroup".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    }
}

/// A workload released by the `capturing:` line is counted from its first call,
/// and the function list it asks for is seen: every program that runs already has
/// its hooks before the line, in every scope.
#[test]
fn every_capture_is_armed_before_its_ready_line() {
    let all = VIEWS as usize;
    for (scope, owned_run) in [
        (Scope::Pid(std::process::id()), false),
        (a_cgroup(), false),
        (Scope::System, false),
        // An owned run's scope is its run cgroup, and its command starts at once.
        (a_cgroup(), true),
    ] {
        let run = arm(&scope, owned_run, &SignalState::new(), None);
        assert_eq!(run.order, [("armed", all), ("ready", all)], "{scope:?}");
    }
}

/// Many programs do not hold the line up: it comes once, before the rest is
/// armed. The one program of `--pid` is waited for.
#[test]
fn the_ready_line_of_a_wide_capture_waits_for_half_a_second_at_most() {
    let all = VIEWS as usize;
    let slowly = |scope: &Scope, first_hook| {
        let first_hook = Duration::from_millis(first_hook);
        arm_slowly(scope, false, &SignalState::new(), None, first_hook).order
    };
    for scope in [a_cgroup(), Scope::System] {
        assert_eq!(slowly(&scope, 500), [("ready", 0), ("armed", all)]);
        assert_eq!(slowly(&scope, 499), [("armed", all), ("ready", all)]);
    }
    let own = Scope::Pid(std::process::id());
    assert_eq!(slowly(&own, 500), [("armed", all), ("ready", all)]);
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

/// The trace header is printed after the arming: a library found only there,
/// whose calls are not decoded, is covered by the header's note.
#[test]
fn the_trace_header_covers_what_the_arming_found() {
    let mut found = one_slot_plan();
    found.slots[0].semantic_authorized = false;
    assert!(!trace::watches_unverified(&one_slot_plan()));
    let mut engine = Engine::arming_pending_for_test(VIEWS, one_slot_plan());
    engine.set_arming_finds_for_test(found);
    let mut session = ScriptedSession::default();
    let empty = crate::plan::AttachPlan::from_slots(Vec::new());
    let header = arm_then_print_header(
        &mut engine,
        &mut session,
        &Scope::System,
        false,
        &mut semantics::State::new(&empty),
        &mut trace::Tracer::new(&empty),
        &SignalState::new(),
        None,
        crate::clock::now(),
        CapturePolicy::Allowlisted,
        |_| 0,
        |_| {},
        str::to_string,
    )
    .expect("the arming runs");
    assert!(header.contains(trace::unverified_note()), "{header}");
}

/// The consumers a terminal step writes to.
struct Consumed {
    state: semantics::State,
    tracker: process::Tracker,
    malformed: u64,
    scheduling: SchedulingAccumulator,
}

impl Consumed {
    fn new() -> Self {
        Self {
            state: semantics::State::new(&one_slot_plan()),
            tracker: process::Tracker::for_producer(
                crate::events::EventsDomain::test_standin(1),
                16,
            ),
            malformed: 0,
            scheduling: SchedulingAccumulator::default(),
        }
    }

    fn consumers(&mut self) -> CaptureConsumers<'_> {
        CaptureConsumers {
            state: &mut self.state,
            tracker: &mut self.tracker,
            tracer: None,
            malformed_records: &mut self.malformed,
            scheduling: &mut self.scheduling,
            stop_quiescence: Default::default(),
        }
    }
}

/// The reasons of the report's gaps about `subject`.
fn gaps<'a>(engine: &'a Engine, subject: &str) -> Vec<&'a str> {
    engine
        .object_skips_for_test()
        .iter()
        .filter(|skip| skip.subject == subject)
        .map(|skip| skip.reason.as_str())
        .collect()
}

/// The last drain could not publish its batch, and the report says so once.
fn assert_unfinished_drain(engine: &Engine) {
    let reasons = gaps(engine, "terminal discovery drain");
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("could not be published")),
        "{reasons:?}"
    );
    assert_eq!(
        engine.capture_facts().discovery_truncated,
        1,
        "counted once"
    );
}

/// The engine of a capture whose target is the test process.
fn capturing_engine() -> Engine {
    Engine::watching_for_test(std::process::id(), 1)
}

fn drain(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    quiesced: Option<TerminalQuiescence>,
    k0_tail: Option<super::capture_common::K0Tail<'_>>,
) -> (bool, Option<ObserverFatal>) {
    drain_terminal_discovery(
        engine,
        session,
        quiesced,
        k0_tail,
        &mut Consumed::new().consumers(),
        crate::clock::now(),
    )
    .expect("the terminal discovery step")
}

fn malformed() -> Result<Option<crate::events::DiscoveryItem>> {
    Ok(Some(crate::events::DiscoveryItem::Malformed))
}

/// A proven quiescence ends the last drain at the quiesced position, so calls
/// after the stop are not reported; without the proof everything left is read.
#[test]
fn the_last_drain_stops_at_the_quiesced_position_only_when_it_is_proven() {
    let quiesced = TerminalQuiescence {
        events_q: 3,
        discovery_q: 7,
    };
    let mut engine = capturing_engine();
    let mut session = ScriptedSession::default();
    session.dequeues.extend([malformed(), malformed()]);
    let tail_records = RefCell::new(Vec::new());
    let tail_malformed = std::cell::Cell::new(0);
    drain(
        &mut engine,
        &mut session,
        Some(quiesced),
        Some((&tail_records, &tail_malformed)),
    );
    assert_eq!(session.collected_to, [7]);
    assert_eq!(tail_malformed.get(), 2, "an open K0 window sees the tail");
    assert_eq!(
        gaps(&engine, "terminal discovery drain"),
        [""; 0],
        "it succeeded"
    );

    let mut engine = capturing_engine();
    let mut session = ScriptedSession::default();
    session.dequeues.extend([malformed(), malformed()]);
    drain(&mut engine, &mut session, None, None);
    assert!(session.collected_to.is_empty(), "no position bound");
    assert!(session.dequeues.is_empty(), "everything left was read");
    assert_eq!(
        gaps(&engine, "terminal discovery drain"),
        [""; 0],
        "it succeeded"
    );
}

/// A last drain that fails does not take the report with it: the loss is named
/// in it and the drain counts as a plan change.
#[test]
fn a_failed_last_drain_is_a_named_gap_and_the_report_goes_on() {
    for quiesced in [
        None,
        Some(TerminalQuiescence {
            events_q: 0,
            discovery_q: 0,
        }),
    ] {
        let mut engine = capturing_engine();
        let mut session = ScriptedSession::default();
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("ring read failed")));
        let (changed, fatal) = drain(&mut engine, &mut session, quiesced, None);
        assert!(changed && fatal.is_none(), "{quiesced:?}");
        assert!(session.dequeues.is_empty(), "the failing read was made");
        assert_unfinished_drain(&engine);
    }
}

/// An observer-wide failure in the last drain is named in the report and handed
/// back, so the run writes the report and then exits nonzero.
#[test]
fn a_fatal_last_drain_is_named_in_the_report_and_handed_back() {
    let mut engine = Engine::empty_for_test();
    let (changed, fatal) = terminal_discovery_outcome(
        &mut engine,
        Err(ObserverFatal::for_test("drain probe".to_string()).into()),
        true,
        false,
        &mut Consumed::new().consumers(),
        crate::clock::now(),
    )
    .expect("a typed fatal is handed back, not raised");
    assert!(changed);
    let fatal = fatal.expect("the fatal reaches the exit status");
    assert!(format!("{fatal:#}").contains("drain probe"), "{fatal:#}");
    assert_unfinished_drain(&engine);
    let reasons = gaps(&engine, "terminal discovery drain");
    assert!(
        reasons.iter().any(|reason| reason.contains("drain probe")),
        "the report names the fatal: {reasons:?}"
    );
}

fn failed_loop() -> Result<CaptureEnd, ObserverFatal> {
    Err(ObserverFatal::for_test("loop probe".to_string()))
}

/// A loop that failed before its stop never reads as a clean capture window:
/// the report names it, whether or not the stop could then be quiesced.
#[test]
fn a_failed_loop_is_a_named_gap_in_the_report_however_the_capture_ends() {
    let mut engine = Engine::empty_for_test();
    let mut published = false;
    let result: Result<()> = finish_loop(
        &mut (&mut engine, &mut (), &mut ()),
        failed_loop(),
        |_, result| Ok(result.unwrap_or(CaptureEnd::Error)),
        |_| Ok(()),
        |_, _, _| {
            published = true;
            Ok(())
        },
    );
    assert!(result.is_err() && published, "the report is still written");
    assert_eq!(gaps(&engine, "capture loop").len(), 1);

    let mut engine = Engine::empty_for_test();
    let mut published = false;
    let error = finish_unquiesced_loop(
        anyhow::anyhow!("quiescence probe"),
        failed_loop(),
        &mut (&mut engine, &mut (), &mut ()),
        |_, _| Ok(()),
        |_| {
            published = true;
            Ok(())
        },
        |_| Ok(()),
    );
    assert!(published, "the report is still written: {error:#}");
    assert_eq!(gaps(&engine, "capture loop").len(), 1);
}

/// A K0 detail window claims a clean record only when nothing can be missing
/// from it.
#[test]
fn a_k0_window_closes_clean_only_on_a_proven_stop_and_a_healthy_loop() {
    assert!(k0_close_is_clean(true, false, CaptureEnd::Signal));
    assert!(!k0_close_is_clean(false, false, CaptureEnd::Signal));
    assert!(!k0_close_is_clean(true, true, CaptureEnd::Signal));
    assert!(!k0_close_is_clean(true, false, CaptureEnd::Error));
}
