//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/tests.rs
//!
//! Newcomer-queue stderr gating test. Lives outside the parent
//! ratchet row; included via `mod`.

use super::timing_summaries_to_emit;

/// CLI text: an all-clear newcomer-queue line stays off default
/// stderr (statistics print under `-v` or
/// `P11SCOPE_CAPTURE_DIAGNOSTICS=1`, per the documented stderr
/// contract); the stop-race oracle runs with that variable set.
/// A newcomer line reporting drops is a real warning and stays.
#[test]
fn timing_summaries_gate_all_clear_newcomer_by_default() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 0 (oldest -), dropped 0 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, false),
        Vec::<&String>::new(),
    );
}
