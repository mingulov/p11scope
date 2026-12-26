//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The scan's modules and pins kept for a seal that runs without a manifest.
    pub(crate) struct ScanMint {
        /// Semantic preparation remains independent of broad count admission.
        semantic_inputs: semantics::SemanticInputs,
        /// Whether a no-manifest scan seal will be attempted for this
        /// run (the driver's deferred-seal condition). The mint stash
        /// below retains a whole pass's aggregate pins, so it is only
        /// kept when an attempt will actually consume it: an ordinary
        /// inventory run must not retain pins for providers its broad
        /// admission never took (e.g. an uninitialized table's object).
        scan_mint_requested: bool,
        /// When the collection of the run's first absorbed scan began.
        first_scan_began_ns: Option<u64>,
        /// DEMO-4: the latest catalog lowering's reconciled scan
        /// modules and aggregate pins, stashed at absorb time for
        /// no-manifest scan-seal attempts (cloned by
        /// `prepare_scan_semantic_subset`; the next absorb replaces it).
        scan_mint_sources: Option<(
            Vec<crate::discovery::identity::ReconciledModule>,
            crate::discovery::identity::PinnedObjects,
        )>,
        /// Whether a scan was stashed since the settle last peeked. A pass
        /// whose scan failed or never reached the absorb leaves the older
        /// stash in place; it must never count as a new sighting.
        scan_mint_fresh: bool,
        /// The scan seal's admission for its start mints (see
        /// `set_scan_mint_admission`); `None` mints every complete provider.
        scan_mint_admission: Option<semantics::ScanAdmission>,
        /// The files that were named when the lane started without them.
        named_at_start: BTreeSet<(Option<u64>, String)>,
    }
}

impl ScanMint {
    pub(crate) fn new() -> Self {
        Self {
            semantic_inputs: semantics::SemanticInputs::new(Vec::new()),
            scan_mint_requested: false,
            first_scan_began_ns: None,
            scan_mint_sources: None,
            scan_mint_fresh: false,
            scan_mint_admission: None,
            named_at_start: BTreeSet::new(),
        }
    }

    /// Whether this run will try a seal from scanned modules alone, so a
    /// pass has to keep them.
    pub(crate) fn wants_scan_sources(&self) -> bool {
        self.scan_mint_requested
    }

    /// The manifests a semantic lane is prepared from.
    pub(crate) fn inputs_mut(&mut self) -> &mut semantics::SemanticInputs {
        &mut self.semantic_inputs
    }

    /// Replace the manifests, keeping `reserved` handle rows for them.
    pub(crate) fn replace_inputs(&mut self, manifests: Vec<PathBuf>, reserved: usize) {
        self.semantic_inputs = semantics::SemanticInputs::new(manifests);
        self.semantic_inputs.set_reserved_rows(reserved);
    }

    pub(crate) fn inputs(&self) -> &semantics::SemanticInputs {
        &self.semantic_inputs
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Puts what the `--manifest` files prove on their own into the attach set
    /// before any pass, so that the calls of these libraries are counted from
    /// the start of the capture and not from the end of the first scan.
    pub(crate) fn absorb_manifest_targets(&mut self) {
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        let inputs = &mut self.scan_mint.semantic_inputs;
        for (plan, pins) in inputs.count_plans(&mut self.engine, policy) {
            let absorbed = self.attach_set.absorb(&plan, &pins);
            for module in absorbed.verdicts.keys() {
                self.attach_set.put_first(module);
            }
            self.record_absorbed(absorbed);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_semantic_manifests(&mut self, manifests: Vec<PathBuf>) {
        self.set_manifests(manifests);
    }

    pub(crate) fn prepare_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        let (preparation, displaced) = self
            .scan_mint
            .semantic_inputs
            .prepare_start(&mut self.engine);
        self.reclaim_displaced_pins(displaced);
        preparation
    }

    pub(crate) fn begin_lane_start(&mut self) {
        self.scan_mint.semantic_inputs.begin_start();
    }

    /// See [`semantics::SemanticInputs::leave_unproven_out`].
    pub(crate) fn leave_unproven_out(
        &mut self,
        files: &semantics::StartFiles,
        scan_subset: bool,
        until: std::time::Instant,
        stopped: &dyn Fn() -> bool,
    ) -> bool {
        self.scan_mint
            .semantic_inputs
            .leave_unproven_out(files, scan_subset, until, stopped)
    }

    pub(crate) fn lane_start_left_any_out(&self) -> bool {
        self.scan_mint.semantic_inputs.left_any_out()
    }

    /// Every library the lane start was asked for and that is not in `seated`,
    /// each once. A scan start that seated nothing is tried again.
    pub(crate) fn left_behind(
        &mut self,
        scan_subset: bool,
        seated: Option<&semantics::StartFiles>,
    ) -> Vec<semantics::LeftBehind> {
        let mint = &mut self.scan_mint;
        if !scan_subset {
            return mint.semantic_inputs.manifests_left_behind(seated);
        }
        let Some((sources, seated)) = mint.scan_mint_sources.as_ref().zip(seated) else {
            return Vec::new();
        };
        let admission = mint.scan_mint_admission.as_ref();
        let behind = mint
            .semantic_inputs
            .scanned_left_behind(sources, admission, seated);
        let files = behind.iter().map(|one| (one.ino, one.path.clone()));
        mint.named_at_start = files.collect();
        behind
    }

    /// Whether this file was named when the lane started without it. New bytes
    /// in it make it another provider, but not another library.
    pub(crate) fn named_at_lane_start(
        &self,
        key: &crate::discovery::identity::PinnedContentKey,
        path: &str,
    ) -> bool {
        let named = &self.scan_mint.named_at_start;
        named
            .iter()
            .any(|(ino, known)| *ino == Some(key.ino()) && known == path)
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
        let admission = self.scan_mint.scan_mint_admission.as_ref();
        admission.map(|admission| admission.keys().cloned().collect())
    }

    /// Restrict the following scan mints to `admitted` providers (pin
    /// plus whole-file digest), or lift the restriction with `None`.
    /// The scan seal sets it before each start attempt from its settle
    /// decision, so the start, its sizes-off retry and its fallback
    /// shell all mint over the same providers.
    pub(crate) fn set_scan_mint_admission(&mut self, admitted: Option<semantics::ScanAdmission>) {
        self.scan_mint.scan_mint_admission = admitted;
    }

    /// Whether a scan was stashed since the last call (taken once): the
    /// settle peek counts a stash only once, so a pass without a new
    /// scan never re-counts the older scan's providers.
    pub(crate) fn take_scan_mint_fresh(&mut self) -> bool {
        std::mem::take(&mut self.scan_mint.scan_mint_fresh)
    }

    /// Whether the latest stashed scan found no provider module (test
    /// witness: the settle peek then mints no subset, a failed peek).
    #[cfg(test)]
    pub(crate) fn scan_mint_scan_is_empty(&self) -> bool {
        matches!(&self.scan_mint.scan_mint_sources, Some((modules, _)) if modules.is_empty())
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
        self.scan_mint.scan_mint_requested = true;
    }

    /// Remember when the run's first scan began.
    pub(super) fn note_scan_began(&mut self, began_ns: Option<u64>) {
        self.scan_mint.first_scan_began_ns = self.scan_mint.first_scan_began_ns.or(began_ns);
    }

    /// How long ago the run's first scan began. Asked at the first peek,
    /// this is what that scan took.
    pub(crate) fn since_first_scan_began(&self) -> Option<std::time::Duration> {
        let began = self.scan_mint.first_scan_began_ns?;
        let now = crate::attach::monotonic_ns()?;
        Some(std::time::Duration::from_nanos(now.saturating_sub(began)))
    }

    /// Whether absorb stashes scan-mint sources for this run (every
    /// production run whose scan seal is armed).
    pub(crate) fn scan_mint_requested(&self) -> bool {
        self.scan_mint.scan_mint_requested
    }

    /// The no-manifest scan mint (DEMO-4), over the same retained
    /// engine facts as [`Self::prepare_semantic_subset`].
    pub(crate) fn prepare_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        // Cloned, never consumed: one lane start mints twice
        // (attach + convert subsets must agree), and a refused
        // start retries on a later pass whose absorb refills the
        // stash with fresher tables anyway.
        let sources = self.scan_mint.scan_mint_sources.clone();
        let admission = self.scan_mint.scan_mint_admission.as_ref();
        let admitted: Option<BTreeSet<_>> =
            admission.map(|admission| admission.keys().cloned().collect());
        match admitted {
            Some(admitted) => {
                let (preparation, displaced) = self
                    .scan_mint
                    .semantic_inputs
                    .prepare_scan_admitting(&mut self.engine, sources, &admitted);
                self.reclaim_displaced_pins(displaced);
                preparation
            }
            None => {
                let (preparation, displaced) = self
                    .scan_mint
                    .semantic_inputs
                    .prepare_scan_start(&mut self.engine, sources);
                self.reclaim_displaced_pins(displaced);
                preparation
            }
        }
    }

    /// Pins a start mint split off own opened files: they close on the
    /// reclaim worker, never on the main loop.
    pub(super) fn reclaim_displaced_pins(
        &mut self,
        displaced: Option<crate::discovery::identity::DisplacedPins>,
    ) {
        if let Some(displaced) = displaced.filter(|displaced| !displaced.is_empty()) {
            self.scan_pass.reclaim().hand_off(displaced);
        }
    }

    /// The unrestricted scan mint the scan seal's settle peeks at: every
    /// complete provider in the current scan, whatever the admission.
    pub(crate) fn peek_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        let sources = self.scan_mint.scan_mint_sources.clone();
        self.scan_mint
            .semantic_inputs
            .prepare_scan(&mut self.engine, sources)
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
        if let Some(replaced) = self.scan_mint.scan_mint_sources.replace(sources) {
            self.scan_pass.reclaim().hand_off(replaced);
        }
        self.scan_mint.scan_mint_fresh = true;
    }
}
