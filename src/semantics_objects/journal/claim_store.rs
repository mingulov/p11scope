//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Admitted invocation claims, their per-key index and the prune state.
pub(super) struct ClaimStore {
    /// Live (filed, unconverted) claims per domain key (fix3 B2):
    /// the mint counts one doomed key's orphans with one probe
    /// instead of scanning the whole claim store per doomed key
    /// (INV-2). Maintained at every claim-store mutation (file,
    /// consume, sweep prune, dead prune, void wipe); zero-count
    /// keys leave the map. Every test mint differentially checks
    /// it against a full scan.
    pub(super) claims_by_key: BTreeMap<JournalDomainKey, usize>,
    /// Exact physical invocation claims, qualified by native domain,
    /// image, caller/router and era authority. A deque represents
    /// duplicate/colliding inputs only; conversion never selects a
    /// winner by FIFO rank. Counts remain bounded by unsettled work.
    pub(super) claims:
        Tracked<BTreeMap<CallIdentity, BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>>>,
    pub(super) claim_counts: usize,
    /// Whether a live-to-dead key transition (or a claim pushed for a
    /// dead key) happened since the last prune: the prune runs only
    /// then. Liveness is monotone-decreasing (death flags and image
    /// taints are sticky, keys are never removed, sightings never insert
    /// under overflow), so a clean flag proves the prune would drop
    /// nothing.
    pub(super) claims_prune_dirty: bool,
    /// Test-only per-claim cost counters: retained-scan visits, claim
    /// calls and prune runs. Production pays nothing for these.
    #[cfg(test)]
    pub(super) test_claim_scan_visits: usize,
    #[cfg(test)]
    pub(super) test_claim_calls: u64,
    #[cfg(test)]
    pub(super) test_prune_runs: u64,
    /// Test-only phase trace: `None` (off) by default; `Some` records
    /// one sample per claim while enabled.
    #[cfg(test)]
    pub(super) test_phase_trace: Option<Vec<TestPhaseSample>>,
    /// Test-only prune-skip oracle: off by default; when on, every
    /// skipped prune re-scans all claims to prove it would drop
    /// nothing. The scan is O(claims) per claim, so it stays behind
    /// this switch instead of taxing every test and wall-time probe.
    #[cfg(test)]
    pub(super) test_prune_oracle: bool,
}

impl ClaimStore {
    pub(super) fn new() -> Self {
        Self {
            claims_by_key: BTreeMap::new(),
            claims: Tracked::new(BTreeMap::new()),
            claim_counts: 0,
            claims_prune_dirty: false,
            #[cfg(test)]
            test_claim_scan_visits: 0,
            #[cfg(test)]
            test_claim_calls: 0,
            #[cfg(test)]
            test_prune_runs: 0,
            #[cfg(test)]
            test_phase_trace: None,
            #[cfg(test)]
            test_prune_oracle: false,
        }
    }
}
