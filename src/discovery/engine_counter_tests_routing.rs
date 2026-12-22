//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine_counter_tests.rs
//!
//! Counter-spec startup routing test. Lives outside the parent
//! ratchet row; included via `mod`.

use super::{CapturePolicy, CounterMode, Engine};

#[test]
fn counter_spec_for_startup_routes_policy() {
    let engine = Engine::empty_for_test();
    let baseline = engine.inputs.counter_pool.snapshot().charged_bytes;
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert!(
            Engine::counter_spec_for_startup(policy, 8, engine.counter_reserver())
                .unwrap()
                .is_none(),
            "{policy:?} builds no counter spec"
        );
    }
    assert_eq!(
        engine.inputs.counter_pool.snapshot().charged_bytes,
        baseline,
        "routing charges nothing"
    );
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let spec = Engine::counter_spec_for_startup(
            CapturePolicy::Counter(mode),
            8,
            engine.counter_reserver(),
        )
        .unwrap()
        .expect("counter policy builds a spec");
        assert_eq!(spec.mode(), mode);
    }
    assert_eq!(
        engine.inputs.counter_pool.snapshot().charged_bytes,
        baseline,
        "sizing charges nothing"
    );
}
