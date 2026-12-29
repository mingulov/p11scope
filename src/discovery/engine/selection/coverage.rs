//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/selection.rs

use super::*;

impl Engine {
    /// `unseen` are the answers of getters that p11scope did not see
    /// ([`Self::unseen_answers`]).
    pub(crate) fn interface_selection(&self, unseen: &UnseenAnswers) -> render::InterfaceSelection {
        let history = self.publish.capture_facts().visible_history();
        let public_modules: BTreeMap<_, _> = history
            .modules
            .keys()
            .copied()
            .enumerate()
            .map(|(index, module)| (module, index as u32))
            .collect();
        let mut selection_truncated = history.selection_truncated;
        let mut surface_indices = BTreeMap::new();
        let mut module_ordinals = BTreeMap::<u32, u16>::new();
        let mut inventory_surfaces = Vec::new();
        let mut surfaces: Vec<_> = history
            .selection_surfaces
            .iter()
            .filter_map(|surface| {
                let stable = self
                    .publish
                    .capture_facts()
                    .module_ids
                    .get(&surface.base.provider)
                    .copied();
                let public = stable.and_then(|module| public_modules.get(&module).copied());
                selection_truncated |= public.is_none();
                public.map(|module| (module, surface))
            })
            .collect();
        surfaces.sort();
        for (module, surface) in surfaces {
            let ordinal = module_ordinals.entry(module).or_default();
            let Ok(index) = u16::try_from(inventory_surfaces.len()) else {
                selection_truncated = true;
                break;
            };
            surface_indices.insert(surface.clone(), (index, module));
            inventory_surfaces.push(render::SelectionSurface {
                module,
                ordinal: *ordinal,
                kind: match surface.base.kind {
                    InventorySurfaceKind::Legacy => "legacy",
                    InventorySurfaceKind::Interface => "interface",
                },
            });
            *ordinal = ordinal.saturating_add(1);
        }

        let mut providers: Vec<_> = self
            .selection
            .selection_bindings
            .values()
            .map(|binding| binding.provider)
            .chain(unseen.libraries())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|stable| {
                let module = public_modules.get(&stable).copied();
                selection_truncated |= module.is_none();
                module
                    .zip(self.selection_coverage(stable, unseen))
                    .map(|(module, coverage)| render::SelectionProvider {
                        module,
                        coverage: match coverage {
                            SelectionCoverageVerdict::Observed => "observed",
                            SelectionCoverageVerdict::ObservedUncovered => "observed_uncovered",
                            SelectionCoverageVerdict::AbsentCovered => "absent_covered",
                            SelectionCoverageVerdict::AbsentUncovered => "absent_uncovered",
                        },
                    })
            })
            .collect();
        providers.sort_by_key(|provider| provider.module);
        providers.dedup_by_key(|provider| provider.module);
        if providers.len() > MAX_LIVE_SELECTION_SURFACES {
            providers.truncate(MAX_LIVE_SELECTION_SURFACES);
            selection_truncated = true;
        }

        let mut standard_exports: Vec<_> = history
            .modules
            .keys()
            .map(|stable| render::StandardExport {
                module: public_modules[stable],
                status: standard_export_status(history.standard_exports.get(stable)),
            })
            .collect();
        if standard_exports.len() > MAX_LIVE_SELECTION_SURFACES {
            standard_exports.truncate(MAX_LIVE_SELECTION_SURFACES);
            selection_truncated = true;
        }

        let mut tuples: Vec<_> = history
            .selections
            .iter()
            .filter_map(|tuple| {
                let Some(module) = public_modules.get(&tuple.module).copied() else {
                    selection_truncated = true;
                    return None;
                };
                let mut inventory_matches: Vec<_> = tuple
                    .inventory_matches
                    .iter()
                    .filter_map(|matched| {
                        let Some((surface, owner)) = surface_indices.get(&matched.surface) else {
                            selection_truncated = true;
                            return None;
                        };
                        if *owner != module {
                            selection_truncated = true;
                            return None;
                        }
                        Some(render::SelectionMatch {
                            surface: *surface,
                            name_agrees: matched.name_agrees,
                            version_agrees: matched.version_agrees,
                        })
                    })
                    .collect();
                selection_truncated |= inventory_matches.len() != tuple.inventory_matches.len();
                inventory_matches.sort_by_key(|matched| {
                    (matched.surface, matched.name_agrees, matched.version_agrees)
                });
                let mut inventory_conflict = false;
                let mut canonical_matches: Vec<render::SelectionMatch> = Vec::new();
                for matched in inventory_matches {
                    if let Some(prior) = canonical_matches
                        .last_mut()
                        .filter(|prior| prior.surface == matched.surface)
                    {
                        inventory_conflict |= prior.name_agrees != matched.name_agrees
                            || prior.version_agrees != matched.version_agrees;
                        prior.name_agrees &= matched.name_agrees;
                        prior.version_agrees &= matched.version_agrees;
                    } else {
                        canonical_matches.push(matched);
                    }
                }
                let inventory_matches = canonical_matches;
                selection_truncated |= inventory_conflict;
                let lost_inventory_authority = tuple.authority == SelectionAuthority::Inventory
                    && (inventory_matches.is_empty() || inventory_conflict);
                Some(render::SelectionTuple {
                    module,
                    request: tuple.request,
                    rv: tuple.rv,
                    result: tuple.result,
                    table_match: !inventory_matches.is_empty(),
                    inventory_matches,
                    authority: if lost_inventory_authority {
                        SelectionAuthority::None
                    } else {
                        tuple.authority
                    },
                    count: tuple.count,
                })
            })
            .collect();
        tuples.sort_by_key(|tuple| serde_json::to_string(tuple).unwrap_or_default());
        tuples.dedup();

        render::InterfaceSelection {
            providers,
            standard_exports,
            inventory_surfaces,
            tuples,
            selection_truncated,
        }
    }

    /// Whether the hooks saw every answer of the library's getters. A hook that
    /// saw no call says that there was none; a counted call without a seen
    /// answer contradicts it, also when other answers were seen.
    pub(crate) fn selection_coverage(
        &self,
        provider: plan::ModuleId,
        unseen: &UnseenAnswers,
    ) -> Option<SelectionCoverageVerdict> {
        let bindings: Vec<_> = self
            .selection
            .selection_bindings
            .values()
            .filter(|binding| binding.provider == provider)
            .collect();
        let missed = unseen.concern(provider);
        if bindings.is_empty() && !unseen.name(provider) {
            return None;
        }
        let observed = bindings.iter().any(|binding| binding.observed);
        let uncovered = missed
            || bindings
                .iter()
                .any(|binding| !binding.observed && !self.is_silently_covered(binding));
        Some(match (observed, uncovered) {
            (true, true) => SelectionCoverageVerdict::ObservedUncovered,
            (true, false) => SelectionCoverageVerdict::Observed,
            (false, true) => SelectionCoverageVerdict::AbsentUncovered,
            (false, false) => SelectionCoverageVerdict::AbsentCovered,
        })
    }

    fn is_silently_covered(&self, binding: &SelectionBindingFact) -> bool {
        binding.coverage.silently_covered()
            && (!self.selection.needs_every_stop(binding.id)
                || self.loader.is_pause_protected(binding.view))
    }

    /// The hooks `attached` came in the scan of `view`, which had the libraries
    /// `before` until then. A library that is new was mapped in the stop that
    /// still holds the process: nothing could call its getter without the hook.
    pub(in crate::discovery::engine) fn open_selection_since_mapped(
        &mut self,
        view: ProcessViewId,
        before: &[ScannedModule],
        attached: &[u64],
    ) {
        if !self.owned_run.is_paused_batch()
            || !self.loader.is_pause_protected(view)
            || self.a_selection_can_be_lost()
        {
            return;
        }
        for id in attached {
            let binding = self.selection.bindings().get(id);
            let is_new = binding.is_some_and(|binding| {
                let mut modules = self.publish.modules().iter();
                modules.any(|module| {
                    module.object == binding.object
                        && module.scanned.view == view
                        && is_newly_observed_module(before, &module.scanned)
                })
            });
            if is_new {
                self.selection.open_since_mapped(*id);
            }
        }
    }

    pub(in crate::discovery::engine) fn open_owned_selection(&mut self, id: u64) {
        if let Some(binding) = self.selection.selection_bindings.get_mut(&id)
            && binding.attached
            && !binding.retired
        {
            binding.coverage.open();
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn close_owned_selection(&mut self, id: u64) {
        if let Some(binding) = self.selection.selection_bindings.get_mut(&id) {
            binding.coverage.close_naturally();
        }
    }

    pub(in crate::discovery::engine) fn close_owned_selection_for_view(
        &mut self,
        view: ProcessViewId,
    ) {
        for binding in self
            .selection
            .selection_bindings
            .values_mut()
            .filter(|binding| binding.view == view)
        {
            binding.coverage.close_naturally();
        }
    }

    pub(in crate::discovery::engine) fn invalidate_silent_selection_coverage(&mut self) {
        for binding in self.selection.selection_bindings.values_mut() {
            binding.coverage.invalidate();
        }
    }

    /// The hook saw a call return. `answered`: with CKR_OK, so it gave an
    /// interface.
    pub(in crate::discovery::engine) fn observe_selection(
        &mut self,
        id: u64,
        at: u64,
        answered: bool,
    ) {
        if let Some(binding) = self.selection.selection_bindings.get_mut(&id) {
            binding.observed = true;
        }
        if answered {
            self.selection.note_interface(id, at);
        }
    }

    pub(in crate::discovery::engine) fn invalidate_selection_coverage(&mut self, id: u64) {
        if let Some(binding) = self.selection.selection_bindings.get_mut(&id) {
            binding.coverage.invalidate();
        }
    }

    /// One unattributed-selection rejection: loss marker, coverage
    /// invalidation, `Rejected` outcome. The binding-unknown site keeps its
    /// silent variant — there is no binding id to invalidate.
    pub(in crate::discovery::engine) fn reject_unattributed_selection(
        &mut self,
        id: u64,
        reason: &str,
    ) -> DiscoveryRecordOutcome {
        self.mark_live_loss("live interface selection", reason);
        self.invalidate_selection_coverage(id);
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    }

    pub(in crate::discovery::engine) fn invalidate_selection_provider_coverage(
        &mut self,
        provider: plan::ModuleId,
    ) {
        for binding in self
            .selection
            .selection_bindings
            .values_mut()
            .filter(|binding| binding.provider == provider)
        {
            binding.coverage.invalidate();
        }
    }

    pub(in crate::discovery::engine) fn invalidate_selection_table_coverage(
        &mut self,
        key: &SelectionTableKey,
    ) {
        let ids: Vec<_> = self
            .selection
            .selection_bindings
            .values()
            .filter(|binding| {
                binding.view == key.view
                    && self
                        .publish
                        .pinned()
                        .owned_timing_key(binding.object)
                        .is_some_and(|provider| provider == key.provider)
            })
            .map(|binding| binding.id)
            .collect();
        for id in ids {
            self.invalidate_selection_coverage(id);
        }
    }

    pub(in crate::discovery::engine) fn reject_selection_attribution(&mut self, binding_id: u64) {
        self.mark_live_loss(
            "live interface selection",
            "a selection record failed binding, context, or process-generation attribution",
        );
        self.invalidate_selection_coverage(binding_id);
    }

    /// Stateless bounded names check (§1.5): keyed O(log n) lookups first,
    /// then the unkeyed sets only when their combined length fits one
    /// stride — past that the view counts as named without scanning, so at
    /// system scale the graph handles every view at one credit per intent
    /// plus one graph. These are original inputs to the bounded graph; a
    /// numeric pending set cannot replace their ProcessView custody.
    /// (`selection_tables` joins the stride gate: no O(log n) range lower
    /// bound is constructible without touching identity.rs. The check stays
    /// one-stride bounded and conservative. See the T4 report.)
    pub(in crate::discovery::engine) fn names_view_bounded(&self, view: ProcessViewId) -> bool {
        #[cfg(test)]
        self.retire.names_inspected.set(0);
        if self.publish.pinned().view_claims(view).is_some()
            || self.view_table.scan_inputs().contains_key(&view)
            || self
                .retire
                .ended()
                .is_some_and(|ended| ended.owner.id() == view)
        {
            return true;
        }
        if self.publish.modules().len()
            + self.selection.selection_claims.len()
            + self.selection.selection_bindings.len()
            + self.selection.selection_tables.len()
            > GRAPH_STRIDE
        {
            return true;
        }
        let mut inspected = 0usize;
        let found = self.publish.modules().iter().any(|module| {
            inspected += 1;
            module.scanned.view == view
        }) || self.selection.selection_claims.keys().any(|key| {
            inspected += 1;
            key.view == view
        }) || self.selection.selection_bindings.values().any(|binding| {
            inspected += 1;
            binding.view == view && !binding.retired
        }) || self.selection.selection_tables.keys().any(|key| {
            inspected += 1;
            key.view == view
        });
        #[cfg(test)]
        self.retire.names_inspected.set(inspected);
        #[cfg(not(test))]
        let _ = inspected;
        found
    }
}
