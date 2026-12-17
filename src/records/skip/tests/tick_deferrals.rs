//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/records/skip/tests/projections.rs
//! Tests (newcomer-isolation tick deferrals).
use super::*;

/// The newcomer-isolation shape matcher accepts the producer's
/// count-bearing sentences (singular and plural, any ASCII-digit
/// counts) and refuses anything appended, prepended, non-numeric
/// or reworded: only digit counts normalize out, never target
/// data.
#[test]
fn newcomer_isolation_matcher_accepts_producer_shapes_only() {
    for reason in [
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)",
        "0 new processes pending; tick admitted 0 for deep scanning (tick limit 1)",
        "1200 new processes pending; tick admitted 64 for deep scanning (tick limit 64)",
    ] {
        assert!(
            is_newcomer_isolation_deferral(reason),
            "the producer shape matches: {reason:?}"
        );
    }
    // The scan-cap looseness precedent: either number suffix is
    // fixed wording, so a mismatched suffix still matches.
    assert!(is_newcomer_isolation_deferral(
        "1 new processes pending; tick admitted 1 for deep scanning (tick limit 64)"
    ));
    for reason in [
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64) ",
        " 3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "three new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted two for deep scanning (tick limit 64)",
        "3 new processes pending; tick admitted 2 for deep scanning (tick limit many)",
        "3 new processes pending; tick admitted 2 for deep scanning",
        "new processes pending beyond the tick admission limit; deferred to the next tick",
        "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        "",
    ] {
        assert!(
            !is_newcomer_isolation_deferral(reason),
            "the near miss refuses: {reason:?}"
        );
    }
}

/// Producer and fold agree: every rendered newcomer-isolation
/// deferral classifies to the tick-quantum kind and renders
/// the finite public reason, never the count-bearing text.
#[test]
fn newcomer_isolation_render_folds_to_the_quantum_reason() {
    use crate::discovery::engine::skip_dedup::DeferralReason;
    for (pending, admitted, limit) in [
        (1usize, 0usize, 64usize),
        (3, 2, 64),
        (0, 0, 1),
        (1200, 64, 64),
    ] {
        let text = DeferralReason::NewcomerIsolation {
            pending,
            admitted,
            limit,
        }
        .render();
        assert!(
            is_newcomer_isolation_deferral(&text),
            "the rendered shape matches: {text:?}"
        );
        let kind = SkipKind::classify("live discovery tick", &text, false);
        assert_eq!(kind, SkipKind::TickQuantumDeferred, "{text:?}");
        let out = kind.render("live discovery tick", false);
        assert_eq!(out.name, "discovery subject");
        assert_eq!(
            out.reason,
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
            "{text:?}"
        );
    }
}
