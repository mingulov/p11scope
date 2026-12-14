//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Latency row rendering.
use super::*;

pub(crate) fn latency_out(
    buckets: &[u64; p11scope_ebpf_common::LATENCY_BUCKETS],
    total: u64,
    max: u64,
) -> LatencyOut {
    LatencyOut {
        approximate: true,
        p50: percentile_ns(buckets, 0.50),
        p95: percentile_ns(buckets, 0.95),
        p99: percentile_ns(buckets, 0.99),
        total,
        max,
    }
}

/// Availability follows the actual row's counter capability, never its values.
pub(crate) fn latency_out_for_mode(report: &SlotReport) -> Option<LatencyOut> {
    match report.mode {
        CounterMode::Counts => None,
        CounterMode::Timestamps => Some(LatencyOut {
            approximate: false,
            p50: None,
            p95: None,
            p99: None,
            total: report.total_ns,
            max: report.max_ns,
        }),
        CounterMode::Latency => Some(latency_out(&report.buckets, report.total_ns, report.max_ns)),
    }
}
