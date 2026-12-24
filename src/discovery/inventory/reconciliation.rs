//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory.rs

use super::*;

impl Engine {
    /// Transitional synchronous scanner seam. The caller owns the I4a window
    /// and lease. Future continuations must preserve this same final bracket;
    /// independently partial receipts cannot be combined into absence authority.
    pub(crate) fn scan_inventory_owner(
        &mut self,
        lease: &ScanLease,
        guard: &mut dyn ImageGuard,
    ) -> Result<ScanReceipt> {
        self.note_graph_inputs_mutated();
        self.scan_inventory_owner_with(lease, guard, scan_process_view)
    }

    pub(in crate::discovery::engine) fn scan_inventory_owner_with(
        &mut self,
        lease: &ScanLease,
        guard: &mut dyn ImageGuard,
        scan: impl FnOnce(
            &ScanRequest<'_>,
            &ProcessView,
            &mut CaptureWorkBudget,
        ) -> std::result::Result<ScanOutcome, String>,
    ) -> Result<ScanReceipt> {
        self.note_graph_inputs_mutated();
        self.require_inventory_lease(lease)?;
        let identity = self.inventory_receipt_identity(lease.owner)?;
        self.check_inventory_image(&identity, guard)?;
        let view = self
            .view_table
            .views()
            .iter()
            .find(|view| view.id() == lease.owner)
            .expect("checked retained view");
        let before_refusals = self.budget.refusal_counts();
        let mut counters = DiscoveryCounters::default();
        // Owner scans file through the single acquire step like every
        // other scan site: past the cap the scan stops with the rest
        // pending under the named budget gap, the receipt stays
        // partial, and the next pass rescans — never a silent over-cap
        // adoption.
        let cancel = self.inputs.cancel_flag().map(|flag| &**flag);
        let scan_started_ns = crate::attach::monotonic_ns()
            .ok_or_else(|| anyhow!("monotonic clock read failed before the inventory scan"))?;
        let result = scan_and_pin_with(
            view,
            self.inputs.module_hints(),
            self.inputs.hooks(),
            &mut self.budget,
            &mut counters,
            false,
            &mut self.stage_timings,
            &mut self.teardown_deferral,
            cancel,
            scan,
            None,
            Filing::Acquire(self.handles.filer(), DeferredReason::Live),
        );
        let pinning_complete = self.budget.stopped_reason().is_none()
            && before_refusals == self.budget.refusal_counts()
            && counters.object_skips.is_empty();
        // File the scan's budget-stop rows into the capture skip
        // list (deduped by exact row, like any mark): a stopped pin is
        // a named loss row in the committed plan, never a silent drop.
        // Every other scan/pin skip stays where it always was —
        // dropped, never newly published ("memory scan refused" rows
        // still publish through the absorb above, as before). The
        // receipt's partiality below carries the coverage verdict
        // beside it. (Attribution already noted each row at the scan
        // loop, so this files without re-noting.)
        for skipped in self.absorb_scan_counters(counters) {
            let budget_stop = skipped.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
                && skipped
                    .reason
                    .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL);
            if budget_stop {
                self.publish.file_exact_skip(skipped);
            }
        }
        self.check_inventory_image(&identity, guard)?;
        match result {
            Ok((modules, pins, complete)) => {
                if !pins.check_unchanged().map_err(anyhow::Error::msg)? {
                    bail!("inventory scan pins changed; existing claims retained");
                }
                let additions = VerifiedAdditions {
                    identity,
                    modules,
                    pins,
                    scan_started_ns,
                };
                Ok(if complete && pinning_complete {
                    ScanReceipt::Complete(VerifiedAbsence(additions))
                } else {
                    ScanReceipt::AdditionsOnly(additions)
                })
            }
            Err(error) => Ok(ScanReceipt::Unavailable {
                owner: lease.owner,
                reason: format!("{error:#}"),
            }),
        }
    }

    pub(crate) fn prepare_inventory_reconciliation(
        &mut self,
        receipt: ScanReceipt,
        guard: &mut dyn ImageGuard,
    ) -> Result<PreparedReconciliation> {
        let (facts, complete) = match receipt {
            ScanReceipt::Complete(VerifiedAbsence(facts)) => (facts, true),
            ScanReceipt::AdditionsOnly(facts) => (facts, false),
            ScanReceipt::Deferred { owner, reason } => {
                bail!(
                    "inventory scan deferred for owner {}: {reason}",
                    owner.get()
                )
            }
            ScanReceipt::Unavailable { owner, reason } => {
                bail!(
                    "inventory scan unavailable for owner {}: {reason}",
                    owner.get()
                )
            }
        };
        self.check_inventory_image(&facts.identity, guard)?;
        let id = facts.identity.owner;
        let view = self
            .view_table
            .views()
            .iter()
            .find(|view| view.id() == id)
            .expect("checked retained view");
        if facts
            .modules
            .iter()
            .any(|module| module.view != id || module.mount_namespace != view.mount_namespace())
        {
            bail!("inventory scan facts name a different retained owner");
        }
        if !facts.pins.check_unchanged().map_err(anyhow::Error::msg)?
            || !self.view_pins_unchanged(id)
        {
            bail!("inventory reconciliation pins changed or unavailable; existing claims retained");
        }
        let mut pins = self.publish.pinned().clone();
        let preserve: Vec<_> = if complete {
            Vec::new()
        } else {
            // Preserve every prior physical claimant and raw alias while
            // refreshing this owner's pin references. Appending pin vectors
            // would charge identical partial observations repeatedly; derived
            // table/target claims are rebuilt below from the full module union.
            pins.view_claims(id)
                .into_iter()
                .flat_map(|claims| {
                    claims
                        .pins
                        .iter()
                        .chain(&claims.tables)
                        .chain(claims.targets.iter().map(|(object, _)| object))
                })
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        let skips = pins.replace_view_pins_proven(
            id,
            facts.pins,
            &preserve,
            // Reconciliation supersede: freshly gathered facts replace
            // the previous generation's pins.
            crate::discovery::refresh_queue::RetirementProof::IdentityChanged,
        );
        if !skips.is_empty() {
            bail!("inventory reconciliation pin identity refused; existing claims retained");
        }
        let mut modules: Vec<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| !complete || module.scanned.view != id)
            .map(|module| module.scanned.clone())
            .collect();
        for module in facts.modules {
            self.merge_tables_marked(&mut modules, module);
        }
        pins.reset_scan_pin_claims();
        // The reconciled owner is this rebuild's fresh view; retained
        // carried views ride through it. The choke authorizes the former
        // and denies the latter (spec §3). No normalize runs here: the
        // rebuild snapshots its riding carriers itself.
        let fresh = BTreeSet::from([id]);
        let candidate = self.live_candidate_with_events(
            pins,
            modules,
            Vec::new(),
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        )?;
        let claim_count = self
            .view_table
            .views()
            .iter()
            .try_fold(0usize, |total, view| {
                let Some(claims) = candidate.pinned.view_claims(view.id()) else {
                    return Ok(total);
                };
                total
                    .checked_add(claims.pins.len())
                    .and_then(|n| n.checked_add(claims.tables.len()))
                    .and_then(|n| n.checked_add(claims.targets.len()))
                    .ok_or_else(|| anyhow!("inventory claim-reference count overflow"))
            })?;
        if claim_count > self.inventory_state()?.config.owners.claim_references {
            bail!("inventory retained claim-reference capacity is exhausted");
        }
        self.check_inventory_image(&facts.identity, guard)?;
        Ok(PreparedReconciliation {
            identity: facts.identity,
            complete,
            scan_started_ns: facts.scan_started_ns,
            candidate,
        })
    }

    /// I3 must call again at publication, including after any asynchronous work.
    /// Passing preparation alone conveys no permission to publish changed links.
    pub(crate) fn revalidate_inventory_reconciliation(
        &mut self,
        prepared: &PreparedReconciliation,
        guard: &mut dyn ImageGuard,
    ) -> Result<()> {
        self.check_inventory_image(&prepared.identity, guard)?;
        if !prepared
            .candidate
            .pinned
            .check_unchanged()
            .map_err(anyhow::Error::msg)?
        {
            bail!("prepared inventory pins changed; existing claims retained");
        }
        Ok(())
    }

    /// The explicit integration seam preparation was built for. I3
    /// revalidates at this publication boundary — including after any
    /// asynchronous work the coordinator ran since preparation — and then
    /// the candidate becomes the engine's exact current state: pins,
    /// modules, plan, corroboration. No session exists on this path, so no
    /// link can attach: the plan commits as facts (admission verdicts
    /// feed the caller registry), never as attach work. Owner
    /// bookkeeping closes the serviced epoch; requests that arrived after
    /// preparation stay pending.
    pub(crate) fn commit_inventory_reconciliation(
        &mut self,
        prepared: PreparedReconciliation,
        guard: &mut dyn ImageGuard,
    ) -> Result<InventoryCommit> {
        self.note_graph_inputs_mutated();
        self.refuse_scoped_refresh_owner(prepared.identity.owner)?;
        self.revalidate_inventory_reconciliation(&prepared, guard)?;
        self.commit_validated_reconciliation(prepared)
    }

    /// A scoped-refresh candidate publishes only through its
    /// permit-backed proof entry: generic commit entries refuse it
    /// while the flag stands, before any boundary check can mutate
    /// its image state.
    pub(super) fn refuse_scoped_refresh_owner(&self, owner: ProcessViewId) -> Result<()> {
        if self
            .inventory_state()?
            .owners
            .get(&owner)
            .is_some_and(|record| record.scoped_refresh)
        {
            bail!(
                "inventory owner is a scoped refresh candidate; only the permit-backed refresh commit may publish it"
            );
        }
        Ok(())
    }

    /// Seal a prepared reconciliation for the scoped permit-backed
    /// apply: complete the provider pin validation (held-fd fstat)
    /// here, before the final membership sample, and retain the held
    /// FDs with the prepared evidence. The coordinator calls this at
    /// the end of its pre-sample preparation; the apply trusts the
    /// seal and performs no provider I/O. A changed or unreadable
    /// pin refuses here, before anything commits.
    pub(crate) fn preflight_scoped_reconciliation(
        prepared: PreparedReconciliation,
    ) -> Result<PreflightedReconciliation> {
        if !prepared
            .candidate
            .pinned
            .check_unchanged()
            .map_err(anyhow::Error::msg)?
        {
            bail!("prepared inventory pins changed; existing claims retained");
        }
        Ok(PreflightedReconciliation { prepared })
    }

    /// The scoped permit-backed apply for a preflighted
    /// reconciliation: bounded pure work only. Revalidates the owner
    /// image, identity, revision, and liveness through the passed
    /// guard (the commit's replay guard over the stored observation),
    /// then applies the candidate. The provider pins stand on their
    /// pre-sample preflight seal — no `check_unchanged` runs here —
    /// while the generic entry above keeps its own boundary check.
    // No generic caller remains: activation and refresh commit
    // through their proof entries below. The entry stays as the
    // refusal boundary any future generic caller must cross.
    #[allow(dead_code)]
    pub(crate) fn commit_preflighted_reconciliation(
        &mut self,
        preflighted: PreflightedReconciliation,
        guard: &mut dyn ImageGuard,
    ) -> Result<InventoryCommit> {
        self.note_graph_inputs_mutated();
        self.refuse_scoped_refresh_owner(preflighted.prepared.identity.owner)?;
        self.commit_preflighted_reconciliation_scoped(preflighted, guard)
    }

    /// The scoped apply itself, reached only through the
    /// permit-backed activation and refresh proof entries (the
    /// generic entry above refuses scoped-refresh candidates).
    pub(super) fn commit_preflighted_reconciliation_scoped(
        &mut self,
        preflighted: PreflightedReconciliation,
        guard: &mut dyn ImageGuard,
    ) -> Result<InventoryCommit> {
        self.note_graph_inputs_mutated();
        self.check_inventory_image(&preflighted.prepared.identity, guard)?;
        self.commit_validated_reconciliation(preflighted.prepared)
    }

    /// Apply a reconciliation whose boundary checks already passed:
    /// fallible eligibility first, then the exact-state swap and
    /// owner bookkeeping. Shared by the generic commit (which
    /// revalidates pins at its boundary) and the scoped apply (whose
    /// pins stand on the pre-sample preflight seal).
    pub(super) fn commit_validated_reconciliation(
        &mut self,
        prepared: PreparedReconciliation,
    ) -> Result<InventoryCommit> {
        self.inventory_state()?;
        self.preflight_candidate_publication(&prepared.candidate)?;
        let PreparedReconciliation {
            identity,
            complete,
            scan_started_ns,
            mut candidate,
        } = prepared;
        self.publish.fold_skips_into(&mut candidate.plan);
        let changed = candidate.plan != *self.publish.plan();
        // Fallible eligibility before any fact mutation: a stale or
        // retired receipt refuses here and replaces nothing.
        {
            let state = self.inventory.as_ref().expect("checked Inventory state");
            let owner = state
                .owners
                .get(&identity.owner)
                .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?;
            if owner.serviced_epoch > identity.requested_epoch {
                bail!("inventory owner serviced a refresh newer than the committed receipt");
            }
        }
        // The commit replaces the whole publication input set even when
        // the plan compares equal, so it dirties the inputs
        // unconditionally: the batch tail republishes on the revision.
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
        // Eligibility was proved before the swap, which cannot retire the
        // owner, so closing the serviced epoch cannot fail.
        let state = self.inventory.as_mut().expect("checked Inventory state");
        let owner = state
            .owners
            .get_mut(&identity.owner)
            .expect("checked retained owner");
        owner.serviced_epoch = identity.requested_epoch;
        let refresh_pending = owner.requested_epoch != owner.serviced_epoch;
        if !refresh_pending {
            owner.dirty = 0;
        }
        if complete {
            owner.last_complete_revision = Some(identity.revision);
        }
        Ok(InventoryCommit {
            owner: identity.owner,
            complete,
            scan_started_ns,
            serviced_epoch: owner.serviced_epoch,
            refresh_pending,
            changed,
        })
    }
}
