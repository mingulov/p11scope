//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Cancellation-adjacent generation-loss diagnostics through the actual Engine.

use super::*;

#[test]
fn named_contradicted_loss_report_defers_without_bail() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let view = engine.view_table.views[0].id();
    assert!(
        engine.view_table.views[0].still_the_same(),
        "precondition: the fixture child is a live current generation"
    );
    // E17 midfinal correction: a loss report the retained pin contradicts
    // (it re-reads Current for this live child) is declined with a partial
    // mark — never recorded as fatal sticky loss — even when cancellation
    // subsequently closes mutation. Recording it bailed the terminal drain
    // with zero COUNT/EVIDENCE records for a healthy capture.
    let mut pending = PendingViewRetirements::new();
    engine.queue_retirement(view, RetirementCause::GenerationLost, &mut pending);
    assert!(
        pending.is_empty(),
        "a declined report queues nothing: {pending:?}"
    );
    assert!(
        !engine.retire.retirement_intents.contains_key(&view),
        "a declined report records no intent: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| skip.reason
            == "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred"),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .stop_word = p11scope_ebpf_common::STOP_GATE_STOP;
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a contradicted report must not abort the batch");
    assert!(
        !engine
            .retire
            .retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "no loss is invented: {:?}",
        engine.retire.retirement_intents
    );
    assert_eq!(
        engine.view_table.views.len(),
        1,
        "the live view stays retained"
    );
    assert!(!engine.expected_target_exit());
}

/// The engine shares the token's flag live: the token is set first
/// and the stop observed after, so a construct-time snapshot in the
/// setter would fail — only the shared flag passes.
#[test]
fn engine_observes_a_stop_after_the_token_is_set() {
    let (_fixture, mut engine, _session) = continuity_route();
    let (token, stop) = crate::run::mint_observable_test_stop();
    engine.set_cancel_flag(token);
    assert!(
        !engine.cancellation_requested(),
        "no stop observed yet: the setter must not invent one"
    );
    stop.observe_sigint();
    assert!(
        engine.cancellation_requested(),
        "the engine must see the stop observed after the token was set"
    );
}

#[test]
fn recorded_named_loss_still_fails_closed() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let view = engine.view_table.views[0].id();
    // Defense in depth: if a loss intent is ever recorded (no production
    // queue path records one without positive evidence anymore), the
    // named capture still fails closed instead of publishing over it.
    engine
        .retire
        .retirement_intents
        .insert(view, RetirementCause::GenerationLost);
    let error = engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("the named process generation changed during live discovery"),
        "{error}"
    );
}

#[test]
fn named_cancellation_with_current_original_does_not_invent_generation_loss() {
    let (_fixture, mut engine, mut session) = continuity_route();
    engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .stop_word = p11scope_ebpf_common::STOP_GATE_STOP;
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .unwrap();
    assert!(engine.view_table.views[0].still_the_same());
    assert!(
        !engine
            .retire
            .retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost)
    );
}

/// A stop during the first scan of a capture is heard before its second
/// process, not when all are scanned.
#[test]
fn a_stopped_first_scan_of_a_capture_begins_no_further_process() {
    let looked_at = |stopped: bool| {
        let stop = std::sync::atomic::AtomicBool::new(stopped);
        let engine = discover_plan(
            &system_args(vec![], Some(6)),
            &Scope::System,
            None,
            Some(&stop),
        )
        .unwrap();
        engine.budget.pass_owner_ref().cursor().pids().len()
    };
    assert!(looked_at(false) > 1);
    assert!(looked_at(true) <= 1);
}
