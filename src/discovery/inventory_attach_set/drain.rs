//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

// Modules with at most this many endpoints drain before larger ones on
// the Multi backend: a module this small fits in one Singles pass (512
// endpoints), so leading with them keeps token providers from starving
// behind a heavily-mapped giant's multi-pass tail.
const SMALL_MODULE_DRAIN_ENDPOINTS: usize = 512;

impl InventoryAttachSet {
    /// Record one pass's mapper counts by raw object key (a catalog's
    /// objects with their mappings); keys that name no retained object
    /// are ignored, and an object seen under several keys sums them.
    /// `system_view` says whether the pass saw the whole system: only then
    /// do the counts estimate how many processes the kernel walks (review
    /// R4); a scope-limited view keeps none.
    pub(crate) fn note_mappers<'a>(
        &mut self,
        system_view: bool,
        counts: impl IntoIterator<Item = (&'a ObjectKey, usize)>,
    ) {
        self.mappers.clear();
        self.mappers_system_view = Some(system_view);
        if !system_view {
            return;
        }
        for (key, count) in counts {
            // A pair key's mappers run both files in an unknown split;
            // each side counts the whole key (an upper bound: budgets
            // stay conservative, never optimistic).
            if let Some(objects) = self.by_raw.get(key) {
                for &object in objects {
                    *self.mappers.entry(object).or_default() += count;
                }
            }
        }
    }

    /// What the last pass knew of the processes mapping `object`. A system
    /// pass that did not see it counts none.
    pub(crate) fn mappers(&self, object: AttachObjectId) -> MapperEstimate {
        match self.mappers_system_view {
            None => MapperEstimate::Unknown,
            Some(false) => MapperEstimate::ScopeLimited,
            Some(true) => MapperEstimate::System(self.mappers.get(&object).copied().unwrap_or(0)),
        }
    }
}

/// The read side the capture facade (Task 6 C3) attaches through. Until it
/// lands, only tests read it.
#[cfg_attr(not(test), allow(dead_code))]
impl InventoryAttachSet {
    /// Drain order for one extend window, per attach backend. On Multi,
    /// small modules (at most [`SMALL_MODULE_DRAIN_ENDPOINTS`] endpoints)
    /// drain first — most-mapped first among them, then
    /// smallest-module-first (shortest-job-first), endpoint-ID tiebreak —
    /// and larger modules follow most-mapped-first: a heavily-mapped
    /// giant's tail spans passes, so leading with it would starve the
    /// token providers queued behind it. On Singles the previous
    /// smallest-module-first order holds (mapper counts never apply):
    /// at 512 endpoints per pass the giant takes the whole run, so small
    /// providers must not wait behind it. Endpoints no admitted module
    /// claims drain last. Mapper counts come from the latest whole-system
    /// pass; a scope-limited view or a pass that has not reported counts
    /// every object at zero, so those keep smallest-module-first. This
    /// decides only the attempt order within one window, never what
    /// attaches: the backlog merges ahead of the fresh delta as sort
    /// input, and the sort then interleaves both, so a fresh small module
    /// still sorts ahead of an old giant tail.
    pub(crate) fn sort_drain_order(
        &self,
        endpoints: &mut [AttachEndpoint],
        backend: AttachBackend,
    ) {
        match backend {
            AttachBackend::Multi => {
                endpoints.sort_by_key(|endpoint| {
                    let size = self.drain_size(endpoint);
                    let mappers = match self.mappers(endpoint.object) {
                        MapperEstimate::System(count) => count,
                        MapperEstimate::ScopeLimited | MapperEstimate::Unknown => 0,
                    };
                    (
                        size > SMALL_MODULE_DRAIN_ENDPOINTS,
                        std::cmp::Reverse(mappers),
                        size,
                        endpoint.id.0,
                    )
                });
            }
            AttachBackend::Singles => {
                endpoints.sort_by_key(|endpoint| (self.drain_size(endpoint), endpoint.id.0));
            }
        }
    }

    /// One endpoint's smallest admitting-module size: the per-endpoint
    /// hint, else the smallest recorded membership holding it, else
    /// `usize::MAX` when no admitted module claims it (those drain last).
    fn drain_size(&self, endpoint: &AttachEndpoint) -> usize {
        self.drain_hint
            .get(endpoint.id.0 as usize)
            .copied()
            .filter(|hint| *hint != usize::MAX)
            .or_else(|| {
                self.modules_with_member(endpoint.id)
                    .filter_map(|module| self.module_endpoints(module))
                    .min()
            })
            .unwrap_or(usize::MAX)
    }
}
