//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

/// Capture-clock basis for every `*_ns` timestamp in the registry.
pub(crate) const CLOCK_BASIS: &str = "CLOCK_MONOTONIC";
/// Unit of every `*_ns` timestamp in the registry.
pub(crate) const CLOCK_UNIT: &str = "ns";

/// Current capture-clock reading. `None` from the clock (a failed
/// `clock_gettime`, effectively unreachable on Linux) reads as zero; the
/// coordinator records a gap when the clock is unavailable.
pub(crate) fn now_ns() -> u64 {
    crate::attach::monotonic_ns().unwrap_or(0)
}

/// Diagnostic-only settlement-latency toggle:
/// `P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY` set to exactly `1`
/// records the per-applied-call ENTRY-to-application delay in 1 ms
/// buckets and prints the cumulative p50/p99/max line beside the
/// stop line. Anything else, including unset, records nothing;
/// default paths are behavior-identical.
pub(crate) const DIAGNOSTIC_SETTLEMENT_LATENCY_ENV: &str = "P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY";

/// Pure predicate over the toggle value: only exactly `1` enables.
pub(crate) fn diagnostic_settlement_latency_by_env_value(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "1")
}

pub(crate) fn diagnostic_settlement_latency_by_env() -> bool {
    diagnostic_settlement_latency_by_env_value(
        crate::env_switches::var_os(DIAGNOSTIC_SETTLEMENT_LATENCY_ENV).as_deref(),
    )
}
