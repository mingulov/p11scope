//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! witness.rs.
use super::*;

#[test]
fn unscoped_scan_with_unavailable_witness_keeps_refusing() {
    let dir = tempfile::tempdir().unwrap();
    let (outcome, _) = scan_overlay_provider(
        &dir,
        false,
        Some(WitnessOutcome {
            verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
            diagnosis: None,
        }),
    );
    assert!(
        outcome.modules().is_empty(),
        "an unscoped unavailable refusal never publishes, got {:?}",
        outcome.modules(),
    );
    assert!(
        outcome
            .skipped()
            .iter()
            .any(|skip| skip.reason == GAP_WITNESS_UNAVAILABLE),
        "the canonical unavailable gap stands, got {:?}",
        outcome.skipped(),
    );
}
