//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Diagnostic settlement-latency histogram buckets: 1 ms linear
/// buckets over [0, 10 s), plus overflow. The 1 ms resolution is the
/// measurement's stated resolution against the 250 ms budget.
pub(crate) const SETTLEMENT_LATENCY_BUCKETS: usize = 10_000;
/// Bucket width in nanoseconds.
pub(super) const SETTLEMENT_LATENCY_BUCKET_NS: u64 = 1_000_000;

/// Diagnostic per-call settlement delay: ENTRY timestamp (the
/// record's `ts_ns` on the ktime/CLOCK_MONOTONIC basis) to registry
/// application, histogrammed in 1 ms buckets. ENTRY precedes END by
/// the call's own duration (microseconds for the throughput
/// providers), so ENTRY-based delays overstate END-based settlement
/// by that negligible amount; plumbing END would cost a field on
/// every admitted call for no verdict change at 250 ms. Counts
/// only, never identities: the histogram cannot name a call.
/// Allocated only while the diagnostic toggle enables it.
pub(crate) struct SettlementLatencyHist {
    buckets: Box<[u64; SETTLEMENT_LATENCY_BUCKETS]>,
    overflow: u64,
    unknown_ts: u64,
    samples: u64,
    max_ms: u64,
}

owned_state! {
    /// Diagnostic delay from a call's entry to its application; nothing is
    /// allocated or timed until it is switched on.
    #[derive(Default)]
    pub(crate) struct SettlementLatency {
        measured: Option<Box<SettlementLatencyHist>>,
    }
}

impl SettlementLatency {
    /// Switching off drops the samples.
    pub(super) fn measure(&mut self, on: bool) {
        if !on {
            self.measured = None;
        } else if self.measured.is_none() {
            self.measured = Some(Box::new(SettlementLatencyHist::new()));
        }
    }

    pub(super) fn call_applied(&mut self, entry_ns: u64, now_ns: impl FnOnce() -> u64) {
        if let Some(hist) = self.measured.as_mut() {
            hist.record(entry_ns, now_ns());
        }
    }

    pub(super) fn summary(&self) -> Option<SettlementLatencySummary> {
        self.measured.as_deref().map(SettlementLatencyHist::summary)
    }
}

/// Cumulative settlement-latency summary for the stop line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SettlementLatencySummary {
    pub samples: u64,
    /// Smallest ms `m` with at least `ceil(q * samples)` samples at
    /// or below `m`, treating overflow as +infinity; when the rank
    /// falls in overflow the percentile is `max_ms` (a finite upper
    /// bound) with `overflow > 0` disclosing it. `None` without samples.
    pub p50_ms: Option<u64>,
    pub p99_ms: Option<u64>,
    pub max_ms: u64,
    pub overflow: u64,
    pub unknown_ts: u64,
}

impl SettlementLatencyHist {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Box::new([0; SETTLEMENT_LATENCY_BUCKETS]),
            overflow: 0,
            unknown_ts: 0,
            samples: 0,
            max_ms: 0,
        }
    }

    /// Record one applied call's ENTRY-to-application delay. A zero
    /// timestamp (scripted calls, or a failed clock read on either
    /// side) carries no delay and counts unknown instead.
    pub(crate) fn record(&mut self, ts_ns: u64, now_ns: u64) {
        if ts_ns == 0 || now_ns == 0 {
            self.unknown_ts = self.unknown_ts.saturating_add(1);
            return;
        }
        let ms = now_ns.saturating_sub(ts_ns) / SETTLEMENT_LATENCY_BUCKET_NS;
        if let Some(bucket) = self.buckets.get_mut(ms as usize) {
            *bucket = bucket.saturating_add(1);
        } else {
            self.overflow = self.overflow.saturating_add(1);
        }
        self.samples = self.samples.saturating_add(1);
        self.max_ms = self.max_ms.max(ms);
    }

    pub(super) fn percentile(&self, numerator: u64, denominator: u64) -> Option<u64> {
        if self.samples == 0 {
            return None;
        }
        // 1-based rank: ceil(q * n), saturating (n > 0 here).
        let rank = self
            .samples
            .saturating_mul(numerator)
            .saturating_add(denominator - 1)
            / denominator;
        let rank = rank.max(1);
        let mut cumulative = 0u64;
        for (ms, count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(*count);
            if cumulative >= rank {
                return Some(ms as u64);
            }
        }
        // The rank falls in overflow: max_ms bounds it above, and
        // the disclosed overflow count says the bound is loose.
        Some(self.max_ms)
    }

    pub(crate) fn summary(&self) -> SettlementLatencySummary {
        SettlementLatencySummary {
            samples: self.samples,
            p50_ms: self.percentile(1, 2),
            p99_ms: self.percentile(99, 100),
            max_ms: self.max_ms,
            overflow: self.overflow,
            unknown_ts: self.unknown_ts,
        }
    }
}

/// Every combination of the retained Joint publication's phase flags
/// (whether its inputs applied, whether its seal targets bound), plus
/// no retained phase at all. The terminal abandon matches it
/// exhaustively: each arm finishes or cancels, none gives up.
/// `UnappliedBound` cannot be built in production (targets bind only
/// after the apply), but it is a combination of the flags, so it has
/// its own arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryJointPhase {
    Absent,
    UnappliedUnbound,
    UnappliedBound,
    AppliedUnbound,
    AppliedBound,
}

/// How an abandoning caller's frame relates to the retained phase:
/// no frame, the phase's own original (identity and frontier), or a
/// frame that names some other publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointFrameEvidence {
    Missing,
    Matching,
    Foreign,
}

pub(super) struct AppliedJointPublication {
    pub(super) identity: RawQuantumIdentity,
    pub(super) frontier: Option<ConsumptionOrdinal>,
    pub(super) base_revision: u64,
    // Borrow labels only from the physical inputs actually prepared for this
    // original. Semantic staging and later arrivals cannot widen the prefix.
    pub(super) physical_prefix_end: Option<usize>,
    pub(super) applied: Option<usize>,
    pub(super) targets_bound: bool,
    pub(super) _storage: crate::semantics_edge::resources::ResourceLease,
}

/// One aggregated per-drain unrouted subject: summed shed calls
/// and per-label counts across drains. Keyed by (subject,
/// bindings) so pre-binding (`with 0 bindings`) sheds stay
/// separable from bound drains for the pre-binding forgiveness
/// accounting. Accumulates silently; the settle disclosure
/// retains one immutable row per key.
pub(super) struct UnroutedAggregate {
    pub(super) total: u64,
    pub(super) labels: BTreeMap<String, u64>,
}

/// The one lane-wide holder-scan pool exhaustion aggregate: the
/// deferred-scan count with the largest attempted total.
/// Per-staging attempted totals vary, but the condition is one, so
/// stagings sum here and the settle disclosure retains one row
/// instead of one gap row per total. Bounded by construction (a
/// single condition).
pub(super) struct ExhaustionAggregate {
    pub(super) deferrals: u64,
    pub(super) max_attempted: u64,
    pub(super) limit: u64,
}

/// The degraded INFO lane's settled state: the first reported
/// startup cause, if any arrived yet, with the run-total
/// downgraded endpoints. Accumulated per receipt (counts alone
/// open the entry: a count-only receipt must never drop its
/// count for want of a cause yet), disclosed once at settle.
pub(super) struct InfoLanePending {
    pub(super) cause: Option<String>,
    pub(super) downgraded: u64,
}

/// The exhaustion aggregate's subject: the only gap row this
/// condition ever retains.
pub(super) const HOLDER_SCAN_POOL_EXHAUSTED_SUBJECT: &str = "holder scan pool exhausted";

/// One aggregated shed-disclosure subject: summed shed interests
/// across stages. Keyed by (subject, note-kind) so the stale note
/// and the refusal loss never merge, even though both describe shed
/// interests. Accumulates silently; the settle disclosure retains
/// one immutable row per key. Bounded by construction (three
/// subjects).
pub(super) struct ShedAggregate {
    pub(super) total: u64,
}

/// Format an aggregated shed reason with its fixed per-subject
/// template: the summed total plus the stable cause list. Unknown
/// subjects fall back to a cumulative total; only the three shed
/// subjects aggregate.
pub(super) fn aggregated_shed_reason(subject: &str, total: u64) -> String {
    if subject == "refresh interests refused" {
        format!(
            "{total} refresh interests refused at the take boundary (requeue- or ingress-refused)"
        )
    } else if subject == "refresh interests shed" {
        format!(
            "{total} refresh interests shed at the take boundary (stale, moved or custody-lost)"
        )
    } else if subject == "reload disclosure identities shed" {
        format!(
            "{total} disclosed identities shed past accumulator caps; the count snapshots stay exact"
        )
    } else {
        format!("{total} {subject} (cumulative)")
    }
}

/// One aggregated per-module demoted-placement marker: the placement
/// count with the module resolved at the first placement. Keyed by
/// (module, subject) so a late-bind storm folds into one counted gap
/// per module instead of one gap per caller. Accumulates silently;
/// the settle disclosure retains one immutable row per key.
pub(super) struct DemotedPlacedAggregate {
    pub(super) placements: u64,
    pub(super) module: Option<ModuleId>,
}

/// Format an aggregated demoted-placement reason: the placement count
/// plus the window-anchor disclosure every placed edge shares (each
/// placed count covers a workload segment from its base read, never
/// the whole workload).
pub(super) fn demoted_placed_reason(placements: u64) -> String {
    format!(
        "a demoted count placed post-demotion growth on this module ({} placement{}): each placed edge's count covers a workload segment starting at its base read, never the whole workload, so per-segment exactness is unverifiable and only the ledger window's upper bound applies",
        placements,
        if placements == 1 { "" } else { "s" },
    )
}

/// One aggregated per-module unproven-seed-exclusion marker: the
/// exclusion count with the module resolved at the first exclusion.
/// Keyed by (module, subject) so a late-bind storm folds into one
/// counted gap per module instead of one gap per caller. Accumulates
/// silently; the settle disclosure retains one immutable row per key.
pub(super) struct UnprovenSeedAggregate {
    pub(super) exclusions: u64,
    pub(super) module: Option<ModuleId>,
}

/// Format an aggregated unproven-seed-exclusion reason: the exclusion
/// count plus the ambiguity every excluded call shares (one
/// first-sight call on a setup endpoint with weak attach-vs-spawn
/// evidence, which may be the setup seed and never reaches an edge;
/// the commit fold may still subsume it when the caller wins none).
pub(super) fn unproven_seed_excluded_reason(exclusions: u64) -> String {
    format!(
        "an unproven setup seed excluded from this module's count ({} exclusion{}): each excluded first-sight single call on a setup endpoint may be the setup seed (weak attach-vs-spawn evidence); excluded calls never reach an edge, but when a caller wins no edge the commit fold subsumes its held absolute and the count covers the call",
        exclusions,
        if exclusions == 1 { "" } else { "s" },
    )
}

/// Format a module-less unproven-seed-exclusion reason: the exclusion
/// count plus the candidate ambiguity (how many recorders shared the
/// endpoint with no single winner, or none resolved). Says "no
/// single module resolved": the candidates may all be resolved
/// while only the winner is not. Never claims a module: the
/// aggregate template's "this module's count" would be a lie on a
/// module-less row.
pub(super) fn unproven_seed_excluded_ambiguous_reason(
    exclusions: u64,
    candidates: usize,
) -> String {
    let detail = if candidates == 0 {
        "no recorder resolved".to_string()
    } else if candidates == 1 {
        "1 candidate recorder".to_string()
    } else {
        format!("{candidates} candidate recorders")
    };
    format!(
        "an unproven setup seed excluded with no single module resolved ({} exclusion{}, {detail}): each excluded first-sight single call on a setup endpoint may be the setup seed (weak attach-vs-spawn evidence); excluded calls never reach an edge, but when a caller wins no edge the commit fold subsumes its held absolute and the count covers the call",
        exclusions,
        if exclusions == 1 { "" } else { "s" },
    )
}

/// Format an aggregated unrouted reason with the exact
/// single-drain template: `{total} calls shed without a route
/// ({label}={count} ...) with/from ...`. Labels sort by name
/// (BTreeMap order), matching the drain formatter. Unknown
/// subjects fall back to the `with {N} bindings` template; only
/// the two unrouted subjects aggregate.
/// The exhaustion aggregate's reason: the deferred-scan count with
/// the largest attempted total, so the one retained row still names
/// the true maximum the per-staging payloads carried.
pub(super) fn aggregated_exhaustion_reason(deferrals: u64, max_attempted: u64) -> String {
    format!(
        "{deferrals} scans deferred past the staging's holder-scan pool (largest attempted total {max_attempted}); the owed rows, held decisions and unstamped exits retry on a later batch"
    )
}

pub(super) fn aggregated_unrouted_reason(
    subject: &str,
    total: u64,
    labels: &BTreeMap<String, u64>,
    bindings: usize,
) -> String {
    let mut parts: Vec<String> = labels
        .iter()
        .map(|(label, count)| format!("{label}={count}"))
        .collect();
    parts.sort();
    let labels = parts.join(" ");
    if subject == "semantic calls unrouted from other callers" {
        format!(
            "{total} calls shed without a route ({labels}) from callers other than the {bindings} bound callers"
        )
    } else {
        format!("{total} calls shed without a route ({labels}) with {bindings} bindings")
    }
}

#[cfg(test)]
mod tests {
    use super::{unproven_seed_excluded_ambiguous_reason, unproven_seed_excluded_reason};

    #[test]
    fn unproven_seed_reason_names_exclusion_count() {
        let two = unproven_seed_excluded_reason(2);
        assert!(
            two.contains("(2 exclusions)"),
            "plural reason must carry the count, got: {two}"
        );
        let one = unproven_seed_excluded_reason(1);
        assert!(
            one.contains("(1 exclusion)") && !one.contains("(1 exclusions)"),
            "singular reason must carry the count, got: {one}"
        );
    }

    #[test]
    fn unproven_seed_ambiguous_reason_names_candidates_never_a_module() {
        let shared = unproven_seed_excluded_ambiguous_reason(1, 2);
        assert!(
            shared.contains(
                "excluded with no single module resolved (1 exclusion, 2 candidate recorders)"
            ),
            "shared reason must name the candidate count, got: {shared}"
        );
        assert!(
            !shared.contains("this module's count"),
            "module-less reason must never claim a module, got: {shared}"
        );
        let none = unproven_seed_excluded_ambiguous_reason(1, 0);
        assert!(
            none.contains("(1 exclusion, no recorder resolved)"),
            "empty reason must say so, got: {none}"
        );
        assert!(
            !none.contains("this module's count"),
            "module-less reason must never claim a module, got: {none}"
        );
        let two = unproven_seed_excluded_ambiguous_reason(2, 1);
        assert!(
            two.contains(
                "excluded with no single module resolved (2 exclusions, 1 candidate recorder)"
            ),
            "aggregate reason must count exclusions with the candidate, got: {two}"
        );
        assert!(
            !two.contains("this module's count"),
            "module-less aggregate must never claim a module, got: {two}"
        );
    }
}
