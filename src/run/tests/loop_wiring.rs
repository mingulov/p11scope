//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rules of the capture loops and the owned handoff that read the source,
//! because only a live BPF session runs these paths and nothing else holds
//! them. Breaking one loses captured data, delays a stop or publishes a false
//! claim. A root cell that drives such a path replaces its test here.

use crate::test_support::split_sources::item_body;

fn run_item(item: &str) -> &'static str {
    item_body("src/run.rs", item)
}

/// Without the reap the sealed report says "handed back, still running" for a
/// child that had already exited.
#[test]
fn both_terminal_seals_reap_an_exited_handoff() {
    for seal in ["fn run_terminal", "fn seal_trace_terminal"] {
        assert!(
            run_item(seal).contains("reap_staged_child_before_seal("),
            "{seal}"
        );
    }
}

/// A discovery frame between work items sees the operator's stop only if the
/// engine holds the capture's stop flag before a loop starts.
#[test]
fn the_engine_takes_the_stop_flag_before_the_capture_starts() {
    let body = run_item("fn run_loop");
    let wired = body
        .find("engine.set_cancel_flag(interrupted.stop_token())")
        .expect("the engine takes the stop flag");
    for capture in ["capture_profile(", "capture_trace("] {
        assert!(wired < body.find(capture).expect(capture), "{capture}");
    }
}

/// The report's `ring_bytes` is the size the loader gave the ring, which is
/// not the plain default for a metrics capture.
#[test]
fn the_report_discloses_the_ring_size_the_loader_chose() {
    assert!(run_item("fn run_terminal").contains("ring_bytes: resolve_capture_ring_bytes("));
}

/// A reaped child's last events are still in its own tail when the handoff
/// seals: the trace seal drains them ahead of the shared ring, or they are
/// lost without a gap.
#[test]
fn the_trace_handoff_seal_drains_the_child_tail_first() {
    let seal = run_item("fn seal_owned_handoff_trace");
    let tail = seal
        .find("drain_original_root_events(")
        .expect("the tail drain");
    assert!(tail < seal.find("drain_trace_events(").expect("the ring drain"));
}

/// A handoff step that fails after the probes attached still publishes what
/// was captured: no arm of the owned startup settles without that report.
#[test]
fn failed_handoff_steps_publish_a_partial_report() {
    let startup = run_item("fn run_owned_inner_with_host");
    assert!(startup.contains("finish_owned_handoff_error("));
    assert!(!startup.contains("finish_capture_error("));
}

/// A fatal from the terminal discovery drain returns after the handoff report
/// is published, not instead of it.
#[test]
fn a_fatal_at_handoff_returns_after_the_report() {
    let seal = run_item("fn seal_owned_handoff_profile");
    for published in [
        "match (commit, deferred_fatal)",
        "match (stdout_result, deferred_fatal)",
    ] {
        assert!(seal.contains(published), "{published}");
    }
}
