//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::joint_seal_reason;
use crate::semantics_objects::journal::JournalGap::{self, *};

/// The seal-ending reasons are frozen snake_case labels for both H9
/// classes; every gap has its own label.
#[test]
fn joint_seal_reasons_use_frozen_labels() {
    assert_eq!(
        joint_seal_reason(H3Loss, "history_loss"),
        "joint_seal_h3_loss_history_loss"
    );
    assert_eq!(
        joint_seal_reason(DomainEnded, "fallback"),
        "joint_seal_domain_ended_fallback"
    );
    assert_eq!(
        joint_seal_reason(ClosureStale, "fallback"),
        "joint_seal_closure_stale_fallback"
    );
    let all: [JournalGap; 24] = [
        FaultChanged,
        FaultUnreadable,
        FaultSaturated,
        Malformed,
        CounterUnprovable,
        ResourceUnavailable,
        H3Pending,
        H3Loss,
        AdapterInvalidated,
        DomainTainted,
        ImageTainted,
        FrontierRegression,
        BootstrapMismatch,
        BoundNotReady,
        ModelRefused,
        DomainEnded,
        ClosureStale,
        Stopped,
        DrainMismatch,
        H3Exhausted,
        Discarded,
        CutExhausted,
        ClaimUnmatched,
        IngestBreakLoss,
    ];
    let labels: std::collections::BTreeSet<_> = all.iter().map(|gap| gap.label()).collect();
    assert_eq!(labels.len(), all.len(), "labels are distinct");
    for label in labels {
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "{label} is snake_case"
        );
    }
}
