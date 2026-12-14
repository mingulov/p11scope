//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_loop_tests.rs
//! Counter-loss freshness tests.

use super::*;

#[test]
fn profile_counter_kernel_loss_stays_fresh_with_evidence() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = metrics::ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let fresh = fixture
        .fresh(
            CounterMode::Timestamps,
            2,
            8,
            Some(metrics::ConsumerFault::KernelLoss),
        )
        .unwrap();
    assert_eq!(
        fresh.kernel_evidence().ring_loss,
        7,
        "counter evidence is never metrics-masked"
    );
    assert_eq!(fresh.kernel_evidence().start_insert_failures, 3);
    let collection = fresh.counter_collection().unwrap();
    assert_eq!(collection["status"], "fresh");
    assert!(collection["failure"].is_null());
    assert_eq!(collection["mode"], "timestamps");
    assert_eq!(collection["generation"], 2);
    assert_eq!(fresh.reports()[0].calls, 8);
    assert_eq!(fixture.reads(), (2, 0));
    // The counted loss renders PARTIAL with its named cause: fold the
    // snapshot's kernel evidence like the production seal does, then
    // the verdict names the loss.
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &fresh);
    evidence.start_insert_failures = fresh.kernel_evidence().start_insert_failures;
    evidence.event_loss = fresh.kernel_evidence().ring_loss;
    evidence.verdict();
    assert_eq!(evidence.completeness, "PARTIAL");
    assert!(
        evidence
            .gap_classes(true)
            .observation
            .causes
            .contains(&"start_insert_failures"),
        "the verdict must name the counted loss"
    );
}
