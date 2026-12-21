//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    #[cfg(test)]
    pub(crate) fn set_semantic_manifests(&mut self, manifests: Vec<PathBuf>) {
        self.set_manifests(manifests);
    }

    pub(crate) fn prepare_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        self.semantic_inputs.prepare(&mut self.engine)
    }

    /// Stash scan-mint sources directly (test seam for the start mint).
    #[cfg(test)]
    pub(crate) fn set_scan_mint_sources_for_test(
        &mut self,
        sources: (
            Vec<crate::discovery::identity::ReconciledModule>,
            crate::discovery::identity::PinnedObjects,
        ),
    ) {
        self.stash_scan_mint_sources(sources);
    }

    /// The scan-mint admission the next start mint reads (test seam).
    #[cfg(test)]
    pub(crate) fn scan_mint_admission_for_test(
        &self,
    ) -> Option<BTreeSet<crate::discovery::identity::PinnedContentKey>> {
        self.scan_mint_admission.clone()
    }

    /// Restrict the following scan mints to `admitted` providers (pin
    /// plus whole-file digest), or lift the restriction with `None`.
    /// The scan seal sets it before each start attempt from its settle
    /// decision, so the start, its sizes-off retry and its fallback
    /// shell all mint over the same providers.
    pub(crate) fn set_scan_mint_admission(
        &mut self,
        admitted: Option<BTreeSet<crate::discovery::identity::PinnedContentKey>>,
    ) {
        if admitted.is_some() {
            self.scan_mint_missing.clear();
        }
        self.scan_mint_admission = admitted;
    }

    /// Admitted providers the last restricted start mint did not find,
    /// taken once: the seal names them instead of narrowing silently.
    pub(crate) fn take_scan_mint_missing(
        &mut self,
    ) -> BTreeSet<crate::discovery::identity::PinnedContentKey> {
        std::mem::take(&mut self.scan_mint_missing)
    }

    /// Whether a scan was stashed since the last call (taken once): the
    /// settle peek counts a stash only once, so a pass without a new
    /// scan never re-counts the older scan's providers.
    pub(crate) fn take_scan_mint_fresh(&mut self) -> bool {
        std::mem::take(&mut self.scan_mint_fresh)
    }

    /// Whether the latest stashed scan found no provider module (test
    /// witness: the settle peek then mints no subset, a failed peek).
    #[cfg(test)]
    pub(crate) fn scan_mint_scan_is_empty(&self) -> bool {
        matches!(&self.scan_mint_sources, Some((modules, _)) if modules.is_empty())
    }

    /// Absorb a completed scan that found no provider, through the
    /// production absorb path (test seam).
    #[cfg(test)]
    pub(crate) fn absorb_empty_scan_for_test(&mut self) {
        self.absorb_lowering(Some(crate::inspect_system::CatalogLowering {
            plan: crate::plan::AttachPlan::from_slots(Vec::new()),
            pins: crate::discovery::identity::PinnedObjects::empty(),
            modules: Vec::new(),
        }));
    }

    /// Mark that this run will attempt the no-manifest scan seal,
    /// so absorb keeps the per-pass mint sources (and their pins)
    /// the attempt consumes. Called by the driver when it arms
    /// its deferred scan seal, before the first pass.
    pub(crate) fn note_scan_mint_requested(&mut self) {
        self.scan_mint_requested = true;
    }

    /// Whether absorb stashes scan-mint sources for this run (every
    /// production run whose scan seal is armed).
    pub(crate) fn scan_mint_requested(&self) -> bool {
        self.scan_mint_requested
    }

    /// The no-manifest scan mint (DEMO-4), over the same retained
    /// engine facts as [`Self::prepare_semantic_subset`].
    pub(crate) fn prepare_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        // Cloned, never consumed: one lane start mints twice
        // (attach + convert subsets must agree), and a refused
        // start retries on a later pass whose absorb refills the
        // stash with fresher tables anyway.
        let sources = self.scan_mint_sources.clone();
        match self.scan_mint_admission.clone() {
            Some(admitted) => {
                let (preparation, displaced) = self.semantic_inputs.prepare_scan_admitting(
                    &mut self.engine,
                    sources,
                    &admitted,
                );
                self.reclaim_displaced_pins(displaced);
                let minted: BTreeSet<_> = preparation
                    .subset
                    .as_ref()
                    .map(|subset| {
                        subset
                            .required()
                            .keys()
                            .filter_map(|id| subset.pins().content_key(*id))
                            .collect()
                    })
                    .unwrap_or_default();
                self.scan_mint_missing = admitted.difference(&minted).cloned().collect();
                preparation
            }
            None => {
                let (preparation, displaced) = self
                    .semantic_inputs
                    .prepare_scan_start(&mut self.engine, sources);
                self.reclaim_displaced_pins(displaced);
                preparation
            }
        }
    }

    /// Pins a start mint split off own opened files: they close on the
    /// reclaim worker, never on the main loop.
    fn reclaim_displaced_pins(
        &mut self,
        displaced: Option<crate::discovery::identity::DisplacedPins>,
    ) {
        if let Some(displaced) = displaced.filter(|displaced| !displaced.is_empty()) {
            self.pass_reclaim.hand_off(displaced);
        }
    }

    /// The unrestricted scan mint the scan seal's settle peeks at: every
    /// complete provider in the current scan, whatever the admission.
    pub(crate) fn peek_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        let sources = self.scan_mint_sources.clone();
        self.semantic_inputs.prepare_scan(&mut self.engine, sources)
    }

    /// Replace the scan-mint stash with this scan's sources and mark it
    /// fresh for the next settle peek. The replaced stash owns the
    /// previous scan's pinned fds: it goes to the reclaim worker, never
    /// dropped on the main loop.
    pub(super) fn stash_scan_mint_sources(
        &mut self,
        sources: (
            Vec<crate::discovery::identity::ReconciledModule>,
            crate::discovery::identity::PinnedObjects,
        ),
    ) {
        if let Some(replaced) = self.scan_mint_sources.replace(sources) {
            self.pass_reclaim.hand_off(replaced);
        }
        self.scan_mint_fresh = true;
    }
}
