//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Domain keys and bindings: which images were seen, which keys they
/// hold, and each key's death evidence.
pub(super) struct Domains {
    /// Test-only Births-path journal visit meter: rows examined
    /// by journal-map iterations (keys, image buckets, taints,
    /// retained rows) the Births pass reaches (reseed bootstrap
    /// clears, reoffer mint probes, void-scoped clears). Short
    /// circuits bump the length (an upper bound). Never authority;
    /// production builds compile it out.
    #[cfg(test)]
    pub(super) test_births_visits: std::cell::Cell<usize>,
    pub(super) keys: Tracked<BTreeMap<JournalDomainKey, JournalDomainState>>,
    /// Death evidence for dead keys (one entry per dead key, bounded
    /// by the key table): when each death was recorded and whether
    /// any refusal grounds in a capable frame. Lives outside the
    /// size-pinned per-key state; incarnation minting reads it.
    pub(super) death_marks: BTreeMap<JournalDomainKey, JournalDeathMarks>,
    /// Births passes served so far: the clock every fallback backoff
    /// counts against ([`JournalAdapter::tick_fallback_backoff`]).
    pub(super) fallback_pass: u64,
    pub(super) image_keys: Tracked<BTreeMap<(u64, u64), Vec<JournalDomainKey>>>,
    /// The latest minted incarnation of each admission binding, keyed
    /// by the binding's incarnation-0 base (B2, round 13): resolving a
    /// binding reads one entry instead of walking the image's whole
    /// append-only key list (INV-2). Only the latest incarnation can
    /// be live: a successor mints past a permanently dead latest
    /// (refused, tainted or ended, flags that never clear), and the
    /// quarantine-end mint retires its blocked latest first. Updated
    /// beside both production `image_keys` appends (attestation,
    /// quorum mint).
    pub(super) binding_latest: BTreeMap<JournalDomainKey, JournalDomainKey>,
    /// (Image, router, caller) triple to domain-tag resolution
    /// (fix3 B2): the mint resolves its binding with one probe
    /// instead of walking the image's whole append-only key list
    /// (INV-2). Updated beside both production `image_keys`
    /// appends, like `binding_latest`; ambiguity sticks because
    /// the history it summarizes never shrinks.
    pub(super) binding_domain_tags: BTreeMap<((u64, u64), u64, u32), DomainTagResolution>,
    /// The last uses-quorum successor minted per binding (fix2 F2),
    /// keyed by the binding's incarnation-0 base: the minted
    /// incarnation plus the void era (`voided_through`) it minted
    /// in. Bounds the mint to one successor per binding per era —
    /// a live latest that still matches this record refuses as
    /// AlreadyMinted instead of churning. One entry per binding
    /// that ever quorum-minted, bounded by the key table.
    pub(super) quorum_mints: BTreeMap<JournalDomainKey, (u32, u64)>,
    /// Test-only count of binding-incarnation resolutions, for the
    /// per-bind work bound.
    #[cfg(test)]
    pub(super) binding_resolutions: std::cell::Cell<usize>,
    pub(super) sightings: Tracked<BTreeMap<(u64, u64), ImageSighting>>,
}

impl Domains {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(test)]
            test_births_visits: std::cell::Cell::new(0),
            keys: Tracked::new(BTreeMap::new()),
            death_marks: BTreeMap::new(),
            fallback_pass: 0,
            image_keys: Tracked::new(BTreeMap::new()),
            binding_latest: BTreeMap::new(),
            binding_domain_tags: BTreeMap::new(),
            quorum_mints: BTreeMap::new(),
            #[cfg(test)]
            binding_resolutions: std::cell::Cell::new(0),
            sightings: Tracked::new(BTreeMap::new()),
        }
    }
}
