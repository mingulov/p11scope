//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory.rs

use super::*;

impl Engine {
    /// Reserve before opening. Failure releases occupancy but burns the ID.
    /// Exact image authority is mandatory even for a still-live pidfd.
    pub(crate) fn open_inventory_owner(
        &mut self,
        pid: u32,
        image: BoundImage,
        guard: &mut dyn ImageGuard,
    ) -> Result<ProcessViewId> {
        self.note_graph_inputs_mutated();
        self.inventory_state()?;
        // An invalid expected image cannot be manufactured: the only
        // production factory builds from a settled binder association, and
        // the scripted constructor refuses zero. Only scope still refuses.
        if !self.inventory_scope_contains(pid) {
            bail!("inventory owner lacks image identity or current scope membership");
        }
        let id = self.allocate_view_id()?;
        let opened = (|| {
            // This owner is opened before the coordinator's scan checkpoint.
            // Keep the prior bounded leader-metadata path; cold discovery is
            // paid by its scan collection and falls back there explicitly.
            let view = ProcessView::open_warm_only(id, pid).map_err(anyhow::Error::msg)?;
            if guard.check(&view, image) != ImageCheck::Exact || !view.still_the_same() {
                bail!("inventory exact-image authority unavailable or changed");
            }
            Ok(view)
        })();
        let view = match opened {
            Ok(view) => view,
            Err(error) => {
                self.release_view_id(id);
                return Err(error);
            }
        };
        let state = self.inventory.as_mut().expect("checked Inventory state");
        state.reservations.remove(&id);
        state.owners.insert(
            id,
            Owner {
                image,
                staged: false,
                scoped_refresh: false,
                revision: 0,
                requested_epoch: 0,
                serviced_epoch: 0,
                last_complete_revision: None,
                dirty: 0,
                recovery_epoch: 0,
                image_state: ImageCheck::Exact,
            },
        );
        self.view_table.retain(view);
        Ok(id)
    }

    /// Provision one staged (provisional) owner for the scoped commit
    /// path: reserve, insert a staged record that grants no authority,
    /// and open its warm view. The record's scope proof arrives only
    /// with the permit-backed activation commit; until then the owner
    /// is inert (no receipt authority, no publication) and must either
    /// activate or release within the same commit. Returns the staged
    /// id with its retained pin for the preparation's observation.
    pub(crate) fn provision_staged_owner(
        &mut self,
        pid: u32,
        image: BoundImage,
    ) -> Result<(ProcessViewId, Arc<PidPin>)> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("provision")
            .map_err(anyhow::Error::msg)?;
        self.note_graph_inputs_mutated();
        self.inventory_state()?;
        // No scope gate here: the staged record is provisional and
        // grants nothing. `inventory_scope_contains` is not weakened;
        // the permit-backed proof gates activation instead.
        let id = self.allocate_view_id()?;
        let view = match ProcessView::open_warm_only(id, pid) {
            Ok(view) => view,
            Err(error) => {
                self.release_view_id(id);
                return Err(anyhow::Error::msg(error));
            }
        };
        let pin = Arc::clone(view.retained_pin_arc());
        let state = self.inventory.as_mut().expect("checked Inventory state");
        state.reservations.remove(&id);
        state.owners.insert(
            id,
            Owner {
                image,
                staged: true,
                scoped_refresh: false,
                revision: 0,
                requested_epoch: 0,
                serviced_epoch: 0,
                last_complete_revision: None,
                dirty: 0,
                recovery_epoch: 0,
                image_state: ImageCheck::Unavailable,
            },
        );
        self.view_table.retain(view);
        Ok((id, pin))
    }

    /// Activate one staged owner under the permit-backed proof: pure
    /// commit work only. Validates the staged view's pid and liveness
    /// against the proof, commits the preflighted reconciliation (the
    /// image revalidates through the passed guard — the commit's
    /// replay guard over the stored observation — while the provider
    /// pins stand on their pre-sample preflight evidence, with no new
    /// provider I/O), flips the record to active, and releases the
    /// scan lease. A refused activation releases the staged record,
    /// view, reservation, and lease as well: nothing staged survives
    /// a failure.
    pub(crate) fn activate_staged_owner(
        &mut self,
        owner: ProcessViewId,
        preflighted: PreflightedReconciliation,
        lease: &ScanLease,
        proof: &crate::discovery::caller_registry::ScopedOwnerProof<'_>,
        guard: &mut dyn ImageGuard,
    ) -> Result<InventoryCommit> {
        self.note_graph_inputs_mutated();
        if !self
            .inventory_state()?
            .owners
            .get(&owner)
            .is_some_and(|record| record.staged)
        {
            bail!("inventory owner is not a staged provisional");
        }
        let view = self
            .view_table
            .view(owner)
            .ok_or_else(|| anyhow!("staged inventory owner has no retained view"))?;
        if view.pid() != proof.pid() || !view.still_the_same() {
            let error = anyhow!("staged owner liveness or pid changed at activation commit");
            return match self.abandon_staged_owner(owner, lease) {
                Ok(()) => Err(error),
                Err(abandon) => Err(anyhow!(
                    "{error:#}; staged release also failed: {abandon:#}"
                )),
            };
        }
        // The record stays staged through the commit: the staged scope
        // exception carries it, and a failed commit releases below.
        let commit = match self.commit_preflighted_reconciliation_scoped(preflighted, guard) {
            Ok(commit) => commit,
            Err(error) => {
                return match self.abandon_staged_owner(owner, lease) {
                    Ok(()) => Err(error),
                    Err(abandon) => Err(anyhow!(
                        "{error:#}; staged release also failed: {abandon:#}"
                    )),
                };
            }
        };
        self.inventory
            .as_mut()
            .expect("checked Inventory state")
            .owners
            .get_mut(&owner)
            .expect("committed staged owner")
            .staged = false;
        self.release_inventory_scan(lease)?;
        Ok(commit)
    }

    /// Release one staged provisional owner that cannot commit: the
    /// staged record, its view, and its ID occupancy. Refuses active
    /// (non-staged) owners: retained owners are never removed here.
    pub(crate) fn release_staged_owner(&mut self, owner: ProcessViewId) -> Result<()> {
        self.note_graph_inputs_mutated();
        self.inventory_state()?;
        let state = self.inventory.as_mut().expect("checked Inventory state");
        if !state.owners.get(&owner).is_some_and(|record| record.staged) {
            bail!(
                "inventory owner is not a staged provisional; retained owners are never released"
            );
        }
        state.owners.remove(&owner);
        self.view_table.drop_inventory_owner(owner);
        self.release_view_id(owner);
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("release_owner")
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }

    pub(super) fn abandon_staged_owner(
        &mut self,
        owner: ProcessViewId,
        lease: &ScanLease,
    ) -> Result<()> {
        let lease_result = self.release_inventory_scan(lease);
        let staged_result = self.release_staged_owner(owner);
        match (lease_result, staged_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(first), Err(second)) => Err(anyhow!("{first:#}; and {second:#}")),
        }
    }

    /// Begin one scoped refresh of an active owner: mark the record
    /// as a scoped-refresh candidate (its scope proof now defers to
    /// the permit-backed refresh commit) and return its proven image
    /// with the retained view pin for the fresh observation. Refuses
    /// staged provisionals, leased owners, owners whose image
    /// already changed, and a second concurrent begin; a refused
    /// begin sets nothing.
    pub(crate) fn begin_scoped_owner_refresh(
        &mut self,
        owner: ProcessViewId,
    ) -> Result<(BoundImage, Arc<PidPin>)> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("begin_refresh")
            .map_err(anyhow::Error::msg)?;
        self.note_graph_inputs_mutated();
        let state = self.inventory_state()?;
        let record = state
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("scoped refresh owner is not retained"))?;
        if record.staged {
            bail!("scoped refresh names a staged provisional; only active owners refresh");
        }
        if record.scoped_refresh {
            bail!("scoped refresh is already in progress for this owner");
        }
        if record.image_state == ImageCheck::Changed {
            bail!("scoped refresh owner image already changed; existing claims retained");
        }
        if state.leases.contains_key(&owner) {
            bail!("scoped refresh owner already holds a scan lease");
        }
        let image = record.image;
        let pin = Arc::clone(
            self.view_table
                .view(owner)
                .ok_or_else(|| anyhow!("scoped refresh owner has no retained view"))?
                .retained_pin_arc(),
        );
        self.inventory
            .as_mut()
            .expect("checked Inventory state")
            .owners
            .get_mut(&owner)
            .expect("checked refresh owner")
            .scoped_refresh = true;
        Ok((image, pin))
    }

    /// Abandon one prepared scoped refresh that cannot commit: clear
    /// the candidate flag and release the scan lease when one was
    /// acquired. The owner and its prior facts stand; only the
    /// prepared candidate dies. A record that is already gone (a
    /// racing release) abandons quietly, like lease release would.
    pub(crate) fn abandon_scoped_owner_refresh(
        &mut self,
        owner: ProcessViewId,
        lease: Option<&ScanLease>,
    ) -> Result<()> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::note("abandon_refresh");
        if let Some(state) = self.inventory.as_mut()
            && let Some(record) = state.owners.get_mut(&owner)
        {
            record.scoped_refresh = false;
        }
        match lease {
            Some(lease) => self.release_inventory_scan(lease),
            None => Ok(()),
        }
    }

    /// Commit one prepared scoped refresh under the permit-backed
    /// proof: bounded pure work only, mirroring
    /// `activate_staged_owner` without the staged flip or any
    /// authority installation. Validates the retained view's pid and
    /// liveness against the proof and commits the preflighted
    /// reconciliation through the passed replay guard over the
    /// stored observation (no provider I/O). The candidate flag
    /// clears and the scan lease releases on every path; a refused
    /// commit retains the owner and its prior facts.
    pub(crate) fn commit_scoped_owner_refresh(
        &mut self,
        owner: ProcessViewId,
        preflighted: PreflightedReconciliation,
        lease: &ScanLease,
        proof: &crate::discovery::caller_registry::ScopedOwnerProof<'_>,
        guard: &mut dyn ImageGuard,
    ) -> Result<InventoryCommit> {
        self.note_graph_inputs_mutated();
        let result = (|| {
            if !self
                .inventory_state()?
                .owners
                .get(&owner)
                .is_some_and(|record| !record.staged && record.scoped_refresh)
            {
                bail!("inventory owner is not an active scoped refresh candidate");
            }
            let view = self
                .view_table
                .view(owner)
                .ok_or_else(|| anyhow!("scoped refresh owner has no retained view"))?;
            if view.pid() != proof.pid() || !view.still_the_same() {
                bail!("scoped refresh owner liveness or pid changed at refresh commit");
            }
            self.commit_preflighted_reconciliation_scoped(preflighted, guard)
        })();
        let release = self.abandon_scoped_owner_refresh(owner, Some(lease));
        match (result, release) {
            (Ok(commit), Ok(())) => Ok(commit),
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
        }
    }

    /// Release one active scoped owner (suspend teardown): rebuild
    /// the remaining owners' facts as the new current state, then
    /// drop the owner record, its view, and its ID occupancy, so
    /// owners-map, view-ID, and claim-reference capacity all return.
    /// Refuses staged provisionals (they release through the staged
    /// path) and leased owners; a refused release changes nothing
    /// (the candidate rebuild is fallible before any mutation).
    pub(crate) fn release_scoped_owner(&mut self, owner: ProcessViewId) -> Result<()> {
        self.note_graph_inputs_mutated();
        self.inventory_state()?;
        {
            let state = self.inventory.as_ref().expect("checked Inventory state");
            let record = state
                .owners
                .get(&owner)
                .ok_or_else(|| anyhow!("scoped release owner is not retained"))?;
            if record.staged {
                bail!(
                    "scoped release names a staged provisional; staged owners release through the staged path"
                );
            }
            if state.leases.contains_key(&owner) {
                bail!("scoped release owner holds a scan lease; release refused");
            }
        }
        let mut pinned = self.publish.pinned().clone();
        // E8 keeps every still-referenced object: live riders keep
        // theirs through their own claims, but carried views ride
        // claimless by design, so the riding modules' required objects
        // must be carried through the removal explicitly — otherwise
        // releasing their last claimant would purge a shared pin and
        // the retained carried module and slot would vanish with it.
        // The released owner's own modules do not ride (filtered
        // below), so owner-only pins still drain.
        let keep: BTreeSet<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view != owner)
            .flat_map(|module| module.required_objects())
            .filter(|id| pinned.summary(*id).is_some())
            .collect();
        pinned.retire_view_except_proven(
            owner,
            // Scoped release is a management decision to stop tracking
            // this owner: re-acquire re-proves from scratch.
            crate::discovery::refresh_queue::RetirementProof::OperatorRemoval,
            &keep,
        );
        // E8 invariant: the removal above must spare every object the
        // keep closure named. (Keep *completeness* is pinned by the
        // carried-dependency twin plus its mutant; this pins keep
        // *respect* at the site.)
        pinned.debug_assert_keep_respected(&keep);
        let modules: Vec<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view != owner)
            .map(|module| module.scanned.clone())
            .collect();
        // This release retires `owner` (whose modules do not ride); retained
        // carried views ride through the rebuild and the choke denies them
        // (spec §3). No normalize runs here: the rebuild snapshots its
        // riding carriers itself.
        let retired = BTreeSet::from([owner]);
        let mut candidate = self.live_candidate_with_events(
            pinned,
            modules,
            Vec::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &retired,
            None,
        )?;
        self.preflight_candidate_publication(&candidate)?;
        self.publish.fold_skips_into(&mut candidate.plan);
        self.publish.commit(CommittedState {
            plan: candidate.plan,
            pinned: candidate.pinned,
            modules: candidate.modules,
            corroboration: candidate.corroboration,
            manifest_fallbacks: candidate.manifest_fallbacks,
        });
        self.selection.commit(
            &self.publish.plan().modules,
            candidate.selection_claims,
            candidate.selection_tables,
        );
        let state = self.inventory.as_mut().expect("checked Inventory state");
        state.owners.remove(&owner);
        state.leases.remove(&owner);
        self.view_table.drop_inventory_owner(owner);
        self.release_view_id(owner);
        Ok(())
    }

    /// The proven image an active owner was retained under (suspend
    /// cancels exactly this installed authority).
    pub(crate) fn inventory_owner_image(&self, owner: ProcessViewId) -> Result<BoundImage> {
        Ok(self
            .inventory_state()?
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?
            .image)
    }

    /// Whether the owner's checked image already ended (`Changed`):
    /// the coordinator routes such owners to suspend instead of any
    /// further scan.
    pub(crate) fn inventory_owner_image_changed(&self, owner: ProcessViewId) -> Result<bool> {
        #[cfg(test)]
        if crate::discovery::engine::inventory_coordinator::step_trace_test::step("image_changed")
            .is_err()
        {
            return Ok(true);
        }
        Ok(self
            .inventory_state()?
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?
            .image_state
            == ImageCheck::Changed)
    }

    /// Refresh epochs for candidate ordering: (requested, serviced).
    /// A serviced epoch behind the requested one is a pending
    /// refresh.
    pub(crate) fn inventory_refresh_epochs(&self, owner: ProcessViewId) -> Result<(u64, u64)> {
        let record = self
            .inventory_state()?
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?;
        Ok((record.requested_epoch, record.serviced_epoch))
    }

    /// Whether any owner still carries the scoped-refresh candidate
    /// flag: the coordinator asserts this is false at each scoped
    /// publication's end, so a missed abandon path cannot strand an
    /// owner behind the generic-commit refusal.
    pub(crate) fn scoped_refresh_in_progress(&self) -> bool {
        self.inventory
            .as_ref()
            .is_some_and(|state| state.owners.values().any(|record| record.scoped_refresh))
    }
}
