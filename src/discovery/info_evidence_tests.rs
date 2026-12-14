//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs
//! INFO evidence deltas surface as counted diagnostics, never silently.

use super::tests::NativeScene;
use super::*;

/// Keymeta Task 7 evidence (spec §17.4, never silent): every
/// nonzero evidence delta reaches the operator as a counted
/// diagnostic, a failed cell read reports its cause, and a
/// healthy quantum (zero deltas, no error) records nothing.
#[test]
fn ingest_info_batch_reports_evidence_deltas_and_errors() {
    let (mut native, _caller) = NativeScene::new();
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [2, 1, 0, 3, 0, 4],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    for expected in [
        "info evidence: 2 stash insert failure(s)",
        "info evidence: 1 unmatched return(s)",
        "info evidence: 3 stash mismatch(s)",
        "info evidence: 4 abandoned in-flight call(s)",
    ] {
        assert!(
            gaps.iter()
                .any(|gap| gap.subject.contains("provider info") && gap.reason.contains(expected)),
            "evidence delta notes a gap ({expected}): {gaps:?}"
        );
    }
    assert!(
        gaps.iter()
            .all(|gap| !gap.reason.contains("nested overwrite")),
        "zero deltas record nothing: {gaps:?}"
    );
    let failed = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: Some("cells broke".into()),
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(failed));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap.reason.contains("info evidence unreadable")
            && gap.reason.contains("cells broke")),
        "an unreadable evidence read notes a gap with its cause: {gaps:?}"
    );
}
