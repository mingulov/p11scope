//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The capture loops as they run, for the source guards: each loop's text with
//! the steps it calls spliced in after their call sites, so ordering and count
//! rules hold across the files the steps live in.

use super::split_sources::{item_body, item_inner};
use std::sync::OnceLock;

/// Steps spliced in where they are called.
const STEPS: [&str; 29] = [
    "open_stdout_or_settle",
    "load_mech_shapes_or_settle",
    "report_loader_readiness",
    "stop_capture_loop",
    "report_loop_end",
    "quiesce_profile",
    "stage_quiesced_from_ring",
    "settle_after_quiesce_error",
    "detach_capture_producers",
    "seal_trace_terminal",
    "reap_staged_child_before_seal",
    "note_unsettled_child",
    "push_discovery_unavailable",
    "emit_seal_summaries",
    "start_scheduling",
    "report_target_caller",
    "arm_around_ready",
    "arm_then_print_header",
    "request_stop_on_signal",
    "run_discovery_pass",
    "decide_capture_end",
    "check_pins_if_due",
    "request_engine_recovery_frame",
    "close_tick",
    "stage_ring_and_wait",
    "drain_terminal_discovery",
    "terminal_discovery_outcome",
    "terminal_events_bound",
    "close_terminal_events",
];

/// The text of `item` in `src/run.rs`. A capture loop comes with its steps;
/// the profile seal, which both of its terminal paths call, follows the loop.
/// Each loop is read once: every step is looked up in the sources again.
pub(crate) fn body(item: &str) -> &'static str {
    static PROFILE: OnceLock<String> = OnceLock::new();
    static TRACE: OnceLock<String> = OnceLock::new();
    match item {
        "fn capture_profile" => PROFILE.get_or_init(|| {
            let mut out = splice(item_body("src/run.rs", item));
            let end = out.rfind('}').expect("a loop body closes");
            let seal = splice(item_body("src/run.rs", "fn run_terminal"));
            out.insert_str(end, &format!("{seal}\n"));
            out
        }),
        "fn capture_trace" => TRACE.get_or_init(|| splice(item_body("src/run.rs", item))),
        _ => item_body("src/run.rs", item),
    }
}

/// `text` with each step's body after each of its calls.
fn splice(text: &str) -> String {
    let mut calls: Vec<(usize, &str)> = Vec::new();
    for step in STEPS {
        let needle = format!("{step}(");
        for (at, _) in text.match_indices(&needle) {
            let before = &text[..at];
            let named = before
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            let line = &before[before.rfind('\n').map_or(0, |line| line + 1)..];
            if named || before.ends_with("fn ") || line.trim_start().starts_with("//") {
                continue;
            }
            calls.push((closing(text, at + needle.len()), step));
        }
    }
    calls.sort_unstable();
    let mut out = String::new();
    let mut copied = 0;
    for (end, step) in calls {
        out.push_str(&text[copied..end]);
        copied = end;
        out.push('\n');
        out.push_str(&splice(item_inner("src/run.rs", &format!("fn {step}"))));
    }
    out.push_str(&text[copied..]);
    out
}

/// The offset just past the parenthesis closing the one opened before `from`.
fn closing(text: &str, from: usize) -> usize {
    let mut depth = 1usize;
    for (offset, byte) in text.bytes().enumerate().skip(from) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return offset + 1;
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed call in a capture loop");
}
