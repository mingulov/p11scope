//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

#[test]
pub(super) fn settlement_latency_toggle_takes_exactly_one() {
    use super::{DIAGNOSTIC_SETTLEMENT_LATENCY_ENV, diagnostic_settlement_latency_by_env_value};
    use std::ffi::OsStr;
    assert_eq!(
        DIAGNOSTIC_SETTLEMENT_LATENCY_ENV,
        "P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY"
    );
    assert!(diagnostic_settlement_latency_by_env_value(Some(
        OsStr::new("1")
    )));
    for other in [
        None,
        Some(OsStr::new("")),
        Some(OsStr::new("0")),
        Some(OsStr::new("true")),
    ] {
        assert!(
            !diagnostic_settlement_latency_by_env_value(other),
            "only exactly 1 enables: {other:?}"
        );
    }
}

#[test]
pub(super) fn settlement_latency_histogram_percentiles_are_exact_to_1ms() {
    use super::SettlementLatencyHist;
    let mut hist = SettlementLatencyHist::new();
    assert_eq!(hist.summary().samples, 0);
    assert_eq!(hist.summary().p99_ms, None);
    // 100 samples at 0..100 ms (entry 1_000_000_000, now staggered).
    for ms in 0..100u64 {
        hist.record(1_000_000_000, 1_000_000_000 + ms * 1_000_000);
    }
    let summary = hist.summary();
    assert_eq!(summary.samples, 100);
    // rank ceil(0.5*100)=50 -> bucket 49; rank ceil(0.99*100)=99 -> 98.
    assert_eq!(summary.p50_ms, Some(49));
    assert_eq!(summary.p99_ms, Some(98));
    assert_eq!(summary.max_ms, 99);
    assert_eq!(summary.overflow, 0);
    assert_eq!(summary.unknown_ts, 0);
}

#[test]
pub(super) fn settlement_latency_histogram_overflow_unknown_and_max() {
    use super::SettlementLatencyHist;
    let mut hist = SettlementLatencyHist::new();
    hist.record(1_000, 1_000 + 250_000_000); // 250 ms in-bucket.
    hist.record(1_000, 1_000 + 12_000_000_000); // 12 s overflows.
    hist.record(0, 2_000); // no timestamp: unknown, not a sample.
    hist.record(1_000, 0); // failed clock read: unknown, not a sample.
    let summary = hist.summary();
    assert_eq!(summary.samples, 2);
    assert_eq!(summary.overflow, 1);
    assert_eq!(summary.unknown_ts, 2);
    assert_eq!(summary.max_ms, 12_000);
    // Both ranks land on the only in-bucket sample.
    assert_eq!(summary.p50_ms, Some(250));
    // rank ceil(0.99*2)=2 falls past the buckets: max bounds it.
    assert_eq!(summary.p99_ms, Some(12_000));
}

#[test]
pub(super) fn settlement_latency_setter_allocates_and_drops() {
    use super::RegistryLimits;
    let mut registry = super::CallerRegistry::new(RegistryLimits::default_limits());
    assert_eq!(registry.settlement_latency_summary(), None);
    registry.set_diagnostic_settlement_latency(true);
    let summary = registry
        .settlement_latency_summary()
        .expect("enabled registry reports");
    assert_eq!(summary.samples, 0);
    registry.set_diagnostic_settlement_latency(false);
    assert_eq!(registry.settlement_latency_summary(), None);
}
