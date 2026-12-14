//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_projection.rs
//! Loss-render tests: lower bounds, START-only freshness, fault evidence.

use super::*;

#[test]
fn counter_rv_lower_bound_renders_in_text_and_json_evidence() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    let fresh = fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("exact reads stay exact");
    assert!(
        fresh
            .counter_collection()
            .unwrap()
            .get("rv_lower_bound")
            .is_none()
    );
    assert!(
        !fresh
            .counter_summary()
            .expect("an exact read has a summary")
            .contains("lower bound")
    );
    assert!(!fresh.has_counter_gap());
    let exhausted = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::RvLowerBound))
        .expect("an rv-exhausted read still publishes its rows");
    let collection = exhausted.counter_collection().unwrap();
    assert_eq!(collection["status"], "fresh");
    assert_eq!(collection["rv_lower_bound"], true);
    assert!(
        exhausted
            .counter_summary()
            .expect("an exhausted read has a summary")
            .contains("lower bound"),
        "the text summary must name the lower bound in plain words"
    );
    assert!(exhausted.has_counter_gap());
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &exhausted);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// A failed acquisition must not relabel the retained rows: the stale
/// snapshot keeps the lower bound of the read that produced its rows,
/// not the failed attempt's. Here the rows came from an exhausted read
/// and the failed attempt never produced a read at all.
#[test]
fn stale_acquire_failure_keeps_the_rows_own_lower_bound() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture
        .fresh(CounterMode::Counts, 1, 5, Some(ConsumerFault::RvLowerBound))
        .expect("an rv-exhausted read still publishes its rows");
    let stale = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::ReadRvs))
        .expect("a failed acquisition must publish stale, never blank");
    assert_eq!(stale.reports()[0].calls, 5);
    assert!(stale.has_counter_gap());
    assert_eq!(
        stale.counter_collection().unwrap(),
        serde_json::json!({
            "mode": "counts",
            "generation": 1,
            "read_window": {"started_ns": 10, "finished_ns": 20},
            "status": "stale",
            "health": null,
            "discontinuity": false,
            "failure": "read_rvs",
            "rv_lower_bound": true,
        })
    );
    assert!(
        stale
            .counter_summary()
            .expect("a stale snapshot has a summary")
            .contains("lower bound"),
        "the text summary must keep the rows' lower bound in plain words"
    );
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// A START-only loss stays fresh and never reports a routing
/// failure; a genuinely misrouted bank still publishes last-good
/// stale with the named routing failure.
#[test]
fn start_only_loss_stays_fresh_while_misroute_stays_stale() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let fresh = fixture
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::StartLoss))
        .expect("a START-only loss must stay fresh");
    let collection = fresh.counter_collection().unwrap();
    assert_eq!(collection["status"], "fresh");
    assert!(collection["failure"].is_null());
    assert_eq!(fresh.kernel_evidence().start_insert_failures, 3);
    assert_eq!(fresh.kernel_evidence().ring_loss, 0);
    assert_eq!(fresh.reports()[0].calls, 9);
    let mut routed = ConsumerFixture::new();
    routed.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = routed
        .fresh(CounterMode::Counts, 1, 9, Some(ConsumerFault::BankRouting))
        .expect("a misrouted bank must publish stale, never blank");
    assert_eq!(stale.counter_collection().unwrap()["status"], "stale");
    assert_eq!(
        stale.counter_collection().unwrap()["failure"],
        "bank_routing"
    );
    assert_eq!(stale.reports()[0].calls, 5);
}

/// A fatal fault plus counted loss publishes last-good stale with
/// the named failure while keeping the evidence: the failed read
/// contributes no rows.
#[test]
fn quarantined_fault_with_loss_publishes_last_good_stale_and_keeps_evidence() {
    use p11scope_ebpf_common::CounterMode;
    let mut fixture = ConsumerFixture::new();
    fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
    let stale = fixture
        .fresh(
            CounterMode::Counts,
            1,
            9,
            Some(ConsumerFault::BankQuarantinedWithLoss),
        )
        .expect("a quarantined bank must publish stale, never blank");
    assert_eq!(stale.reports()[0].calls, 5);
    // The fixture rows run entered = returned + 1, so last good
    // carries one in-flight call; the failed read adds nothing.
    assert_eq!(stale.reports()[0].in_flight, 1);
    let collection = stale.counter_collection().unwrap();
    assert_eq!(collection["status"], "stale");
    assert_eq!(collection["failure"], "bank_quarantined");
    assert_eq!(collection["mode"], "counts");
    assert_eq!(collection["generation"], 1);
    assert_eq!(stale.kernel_evidence().ring_loss, 7);
    assert_eq!(stale.kernel_evidence().start_insert_failures, 3);
    let mut evidence = crate::render::tests::evidence();
    evidence.verdict();
    crate::render::apply_counter_snapshot(&mut evidence, &stale);
    assert_eq!(evidence.completeness, "PARTIAL");
}
