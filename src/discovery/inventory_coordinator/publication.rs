//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::successor::HandoffRefusal;
use super::*;
use crate::inspect_system::inventory_cgroup::ScopedCollectionGap;
use scopekit_cgroup::walk::CgroupIncomplete;

/// What one batch commit published: both revisions, which the ordering
/// test pins as advanced synchronously with the commit return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatchReceipt {
    pub engine_facts: u64,
    pub engine_published: u64,
    pub registry_facts: u64,
    pub registry_published: u64,
    pub registry_applied: usize,
}

/// Move the existing commit locals intact. Cgroup membership pins, work
/// charges, event allocation and completion counters survive every Pending
/// slice; collection.finish runs only at the actual publication boundary.
pub(super) struct PublicationCompletion {
    pub(super) cgroup: Option<(CgroupCollection, u64)>,
    pub(super) events: Vec<CallerEvent>,
    pub(super) admitted: usize,
    pub(super) scan_callers: usize,
}

/// Which extend produced a receipt: the activating extend (before pass
/// one runs) or a scan-pass extend (inter-pass tick flushes ride along
/// as pass receipts; they never carry deferred endpoints). Only
/// scan-pass receipts count toward the deferral-fold pass span and
/// per-pass peak; the activation receipt stages rows and folds ids
/// like any receipt but is not a scan pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiptKind {
    Activation,
    Pass,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(crate) fn publication_pending(&self) -> bool {
        self.joint_commit.pending().is_some() || self.registry.publication_pending()
    }

    pub(super) fn prepare_physical_publication(
        &mut self,
        engine_changed: bool,
        mut lane: Option<&mut AttestedSemanticLane>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PublicationCompletion> {
        // One shared teardown-deferral window for this publication:
        // the owner and refresh scans below inherit the previous
        // pass's spent budget without this reset.
        self.engine.begin_teardown_pass();
        self.retry_pending_leader_exits();
        // Original cgroup custody is still in self during the fallible engine
        // tail. Scoped preparation/staging then has no later fallible tail.
        self.engine.publish_batch_tail(engine_changed)?;
        // Fresh per-publication proof tracking for the tail adjudication.
        // Tail bits are NOT cleared here: they join this publication's
        // cut directly, and drain in the finalizer either way.
        self.semantic_tail.publication_began();
        let mut publishing_cgroup = self.cgroup_pass.take_pending();
        let mut scoped_events = Vec::new();
        let mut scoped_semantic_successors = Vec::new();
        let mut scoped_admitted = 0;
        let mut scoped_scan_callers = 0;
        let mut cgroup_share_proven = false;
        if let Some((collection, now_ns)) = &mut publishing_cgroup {
            collection.leave_out_replaced();
            // Data-always scan-only: an operator stop
            // during the first pass publishes the members it actually
            // scanned, without end-sample permits or native attach. Later
            // passes keep the trailing discard (results already exist).
            let scan_only_observed = collection.scan_only_observed();
            let scan_only = collection.outcome()
                == ScopedCollectionOutcome::Cancelled(
                    scopekit_cgroup::walk::CollectionStop::OperatorStop,
                )
                && self.scan_pass.number() == 1
                && self.adapter.len() == 0
                && !scan_only_observed.is_empty();
            // Dead custody can never re-enter: release those handoffs
            // before the transaction prepares anything.
            self.release_dead_handoffs();
            // At most one held handoff commits per pid in a transaction.
            let mut handoff_pids = BTreeMap::new();
            for (old, pending) in self.successor.held() {
                let previous = handoff_pids.insert(pending.pid, *old);
                debug_assert!(previous.is_none(), "at most one held handoff per pid");
            }
            let work = collection.work();
            let pids: Vec<u32> = if work.charge(
                collection
                    .member_pids()
                    .count()
                    .saturating_mul(2)
                    .saturating_add(1),
            ) {
                collection.member_pids().collect() // private cap128; charged before allocation
            } else {
                Vec::new()
            };
            let mut prepared = BTreeMap::new();
            let mut prepared_handoffs = BTreeMap::new();
            for pid in pids {
                if !work.charge(6) {
                    break;
                }
                if let Some(&old) = handoff_pids.get(&pid) {
                    // While its handoff stands, a member does not take the
                    // ordinary fresh-open path: verify the held handoff
                    // against current truth and require the walk to show its
                    // current image.
                    // Anything unproven here stays held silently for a
                    // fresher walk; only terminal refusals consume.
                    let Some(pending) = self.successor.held().get(&old) else {
                        continue;
                    };
                    let verified = self.verify_pending_successor(pending);
                    let (mint_start, mint_exe) = (pending.mint_start, pending.mint_exe.clone());
                    // Untold is no end: the handoff stays held.
                    if let Err(HandoffRefusal::Untold(_)) = verified {
                        continue;
                    }
                    if let Err(HandoffRefusal::Refused(failure)) = verified {
                        self.successor.take(old);
                        scoped_events.push(CallerEvent::AdmitFailed {
                            pid,
                            reason: failure.reason,
                            budget: failure.budget,
                        });
                        // A program that replaced itself once more is no
                        // failure of this pass, which read what it is now:
                        // it is admitted below like one met anew.
                    } else {
                        let Some(preparation) = collection.preparation(pid) else {
                            continue;
                        };
                        if preparation.generation().start_time == mint_start
                            && preparation.generation().exe == mint_exe
                        {
                            // The verified pre-sample generation travels with
                            // the handoff: commit matches it against the end
                            // sample with no post-sample generation recapture;
                            // permit.check() custody liveness reread excepted
                            // (refuses on mismatch, supplies no replacement
                            // identity).
                            prepared_handoffs.insert(pid, (old, preparation.generation().clone()));
                        }
                        continue;
                    }
                }
                let Some(preparation) = collection.preparation(pid) else {
                    continue;
                };
                match self.adapter.prepare_scoped_caller(&preparation) {
                    Ok(pin) => {
                        prepared.insert(pid, pin);
                    }
                    Err(failure) => {
                        collection.preparation_failed(pid);
                        scoped_events.push(CallerEvent::AdmitFailed {
                            pid,
                            reason: failure.reason,
                            budget: failure.budget,
                        });
                    }
                }
            }
            // Owner scans use the original prepared source pin, while this
            // collection still owns its membership/generation bracket. At
            // most four attempts (including failures) allocate proof here.
            let mut semantic_prepared = Vec::with_capacity(4);
            if let Some(lane) = lane
                .as_deref_mut()
                .filter(|lane| lane.is_live() && !lane.is_finished())
            {
                let eligible = if work.charge(prepared.len().saturating_add(1)) {
                    prepared.values().filter_map(|pin| pin.existing()).collect()
                } else {
                    BTreeSet::new()
                };
                for attempt in self
                    .semantic_refresh_attempts(lane, Some(&eligible), |units| work.charge(units))
                {
                    if !work.charge(4) {
                        break;
                    }
                    let Some(module) = attempt.module else {
                        self.semantic_admission_refused(
                            attempt.caller,
                            "provider_mapping_unproven",
                        );
                        continue;
                    };
                    let candidate = prepared
                        .values()
                        .find(|pin| pin.existing() == Some(attempt.caller))
                        .and_then(|pin| self.prepare_scoped_semantic_candidate(pin, lane.domain()));
                    let Some(candidate) = candidate else {
                        self.semantic_admission_refused(attempt.caller, "caller_custody_unproven");
                        continue;
                    };
                    match lane.prepare_caller_admission(
                        candidate.pin(),
                        attempt.slot,
                        &module,
                        |bytes| self.registry.reserve_semantic_storage(bytes),
                    ) {
                        Ok(owner) => semantic_prepared.push((candidate, owner)),
                        Err(reason) => {
                            self.semantic_admission_prepare_failed(attempt.caller, reason)
                        }
                    }
                    if !work.charge(0) {
                        break;
                    }
                }
            }
            // Native owner preparation: all owner I/O completes
            // here, before the final membership sample. Only prepared
            // members with a live caller qualify, split into
            // activations (not yet owning) and refreshes (owning);
            // the commit below spends one shared scoped commit under
            // borrowed final-sample permits and releases the rest.
            // Without an acquisition handle nothing prepares: the
            // commit keeps the standing unavailable disclosure.
            let owner_candidates: Vec<(u32, CallerId, crate::inspect_system::MemberGeneration)> =
                prepared
                    .iter()
                    .filter_map(|(pid, pin)| {
                        pin.existing()
                            .map(|caller| (*pid, caller, pin.generation().clone()))
                    })
                    .collect();
            let handle_present = acquisition.is_some();
            let mut invalidated_owners = BTreeSet::new();
            let (staged_owners, staged_refreshes) = match acquisition {
                None => (Vec::new(), Vec::new()),
                Some(acq) => {
                    let (activations, mut refreshes): (Vec<_>, Vec<_>) =
                        owner_candidates.into_iter().partition(|(_, caller, _)| {
                            !self.native_owners.owner_of(*caller).is_some()
                        });
                    let staged = self.prepare_scoped_native_owners(activations, &work, &mut *acq);
                    // Refresh preparation runs only when no activation
                    // was staged: the pass's one scoped commit then
                    // belongs to the activation, and the refresh waits
                    // silently for a later pass.
                    let refreshes = if staged.is_empty() {
                        refreshes.sort_by_key(|(pid, caller, _)| {
                            let serviced = self
                                .native_owners
                                .owner_of(*caller)
                                .and_then(|owner| self.engine.inventory_refresh_epochs(owner).ok())
                                .map(|(_, serviced)| serviced)
                                .unwrap_or(u64::MAX);
                            (serviced, *pid)
                        });
                        self.prepare_scoped_native_refreshes(
                            refreshes,
                            &work,
                            &mut *acq,
                            &mut invalidated_owners,
                        )
                    } else {
                        Vec::new()
                    };
                    (staged, refreshes)
                }
            };
            // Prepare every provider read while retaining exclusive attach-set
            // custody. No aliases/endpoints/memberships are published here.
            let provider = if collection.reserve_projection(self.registry.edge_count()) {
                match self
                    .attach_set
                    .prepare_absorption(collection.provider_inputs(), |units| work.charge(units))
                {
                    Ok(provider) => Some(provider),
                    Err(reason) => {
                        collection.preparation_incomplete();
                        self.registry.record_gap(RegistryGap {
                            caller: None,
                            module: None,
                            pid: None,
                            subject: "cgroup provider preparation incomplete".into(),
                            reason,
                            budget: None,
                            units: None,
                        });
                        None
                    }
                }
            } else {
                None
            };
            let requested = if provider.is_some()
                && work.charge(
                    prepared
                        .len()
                        .saturating_add(prepared_handoffs.len())
                        .saturating_mul(8)
                        .saturating_add(1),
                ) {
                prepared
                    .keys()
                    .copied()
                    .chain(prepared_handoffs.keys().copied())
                    .collect()
            } else {
                BTreeSet::new()
            };
            if !scan_only {
                collection.sample_end(&requested);
            }
            // Admission detection runs per incarnation at commit, after
            // the end sample and the commit validation: stale native
            // records order against detection time, never the
            // pass-start clock (F7a).
            let mut allowed = BTreeSet::new();
            let mut allowed_callers = BTreeSet::new();
            for (pid, pin) in prepared {
                let Some(permit) = collection.permit(pid) else {
                    continue;
                };
                match self.adapter.commit_scoped_caller(
                    pin,
                    permit,
                    *now_ns,
                    &mut crate::attach::monotonic_ns,
                ) {
                    Ok((id, admitted)) => {
                        allowed.insert(pid);
                        allowed_callers.insert(id);
                        if admitted {
                            scoped_admitted += 1;
                            scoped_events.push(CallerEvent::Admitted { id });
                        }
                    }
                    Err(failure) => scoped_events.push(CallerEvent::AdmitFailed {
                        pid,
                        reason: failure.reason,
                        budget: failure.budget,
                    }),
                }
            }
            // Held handoffs commit under their own exact member permits:
            // borrow the permit, commit the moved custody, finish. No
            // permit this transaction holds the handoff for a fresher one.
            for (pid, (old, generation)) in prepared_handoffs {
                let Some(pending) = self.successor.take(old) else {
                    continue;
                };
                let Some(permit) = collection.permit(pid) else {
                    self.successor.hold(old, pending);
                    continue;
                };
                if matches!(
                    self.adapter.source().life(&pending.custody),
                    Life::Unknown(_)
                ) {
                    self.successor.hold(old, pending);
                    continue;
                }
                let semantic = pending.semantic;
                match self.adapter.commit_handoff_caller(
                    pid,
                    pending.custody,
                    permit,
                    generation,
                    *now_ns,
                    &mut crate::attach::monotonic_ns,
                ) {
                    Ok((new, admitted)) => {
                        if let Some(semantic) = semantic {
                            scoped_semantic_successors.push((new, semantic));
                        }
                        allowed.insert(pid);
                        allowed_callers.insert(new);
                        if admitted {
                            scoped_admitted += 1;
                            scoped_events.push(CallerEvent::ExecRetired { old, new });
                        }
                    }
                    Err(failure) => scoped_events.push(CallerEvent::AdmitFailed {
                        pid,
                        reason: failure.reason,
                        budget: failure.budget,
                    }),
                }
            }
            if scan_only {
                // No permits past an operator stop (F9): admit the scanned
                // pids scan-pinned for display only. No native owners stage
                // from this pass (prepared is empty, so the owner blocks
                // above staged nothing), and no attach starts below.
                allowed = scan_only_observed.clone();
                let events = self.adapter.reconcile_detected(
                    &scan_only_observed,
                    &mut |_| ImageAuthority::ScanPinned,
                    *now_ns,
                    &mut crate::attach::monotonic_ns,
                );
                for event in &events {
                    if matches!(event, CallerEvent::Admitted { .. }) {
                        scoped_admitted += 1;
                    }
                }
                scoped_events.extend(events);
                for pid in &scan_only_observed {
                    if let Some(id) = self.adapter.live_id(*pid) {
                        allowed_callers.insert(id);
                    }
                }
            }
            if self.adapter.take_detection_clock_failed() {
                self.leader_exit.clocks_diverged(&mut self.binder);
            }
            scoped_scan_callers = allowed.len();
            collection.observe_allowed(&allowed);
            let taken = collection.taken();
            let mut catalog = if scan_only {
                collection.catalog_scan_only(&allowed)
            } else {
                collection.catalog(&allowed)
            };
            // Same fold as `absorb_catalog_excluded`, inline: `provider`
            // borrows the attach set, so only disjoint field access fits.
            for record in std::mem::take(&mut catalog.excluded) {
                self.engine.budget.push_excluded(record);
            }
            let absorbed = match (provider, catalog.lowering.take()) {
                (Some(provider), Some(lowering)) => {
                    let absorbed = match provider
                        .absorb(&lowering.plan, &lowering.pins, |units| work.charge(units))
                    {
                        // Setup classification for the prepared path,
                        // like every other publication route: the
                        // matches reuse the absorb's already-prepared
                        // object identity, so the commit performs no
                        // provider reads for them.
                        Ok(absorbed) => Some(absorbed),
                        Err(reason) => {
                            collection.preparation_incomplete();
                            self.registry.record_gap(RegistryGap {
                                caller: None,
                                module: None,
                                pid: None,
                                subject: "cgroup provider consumption incomplete".into(),
                                reason,
                                budget: None,
                                units: None,
                            });
                            None
                        }
                    };
                    // DEMO-4, like `absorb_lowering`: retain this
                    // pass's reconciled scan modules and their
                    // aggregate pins for one no-manifest scan-seal
                    // attempt after the pass. Only when the run will
                    // actually attempt that seal, and only disjoint
                    // field access fits beside the provider borrow.
                    if self.scan_mint.wants_scan_sources() {
                        if lowering.modules.is_empty() {
                            // A scan that reconciled no provider
                            // replaces the stash too (see
                            // `absorb_lowering`).
                            self.stash_scan_mint_sources((
                                Vec::new(),
                                crate::discovery::identity::PinnedObjects::empty(),
                            ));
                        } else {
                            let crate::inspect_system::CatalogLowering { pins, modules, .. } =
                                lowering;
                            self.stash_scan_mint_sources((modules, pins));
                        }
                    }
                    absorbed
                }
                _ => None,
            };
            let out_of_work = collection.out_of_work();
            self.cgroup_pass
                .note_work(taken.len(), out_of_work, collection.work_used());
            if absorbed.is_some() {
                self.cgroup_pass.too_large().fits(&taken);
            } else if out_of_work
                && taken.len() == 1
                // The next pass goes on where this one ended.
                && !self.cgroup_pass.file_facts().resume_observation().raised
                && let Some(pid) = taken.first()
            {
                let task = (*pid, collection.member_start_time(*pid).flatten());
                self.pass_over_too_large(task);
            }
            // A pass that could not hook looked at nobody: the same members
            // are taken again.
            self.cgroup_pass.publishing(if absorbed.is_some() {
                taken
            } else {
                BTreeSet::new()
            });
            // The prepared guard has been consumed/dropped, so ordinary staging
            // can borrow the coordinator again. It performed no provider reads.
            for (new, semantic) in scoped_semantic_successors.drain(..) {
                self.publish_semantic_successor(new, Some(semantic));
            }
            self.apply_reconcile_events(&scoped_events, *now_ns);
            let verdicts =
                absorbed.map_or_else(BTreeMap::new, |absorbed| self.record_absorbed(absorbed));
            self.project_catalog(&catalog, &verdicts, *now_ns);
            // Who was looked at orders the next pass, as after a system pass.
            self.note_applied_scan_tasks(&catalog);
            if let Some(lane) = lane {
                for (candidate, prepared) in semantic_prepared {
                    // The same final sampled member owns this permit. No
                    // owner/provider scan, PID reopen, or replacement
                    // candidate can run beyond this boundary.
                    let permit = collection.permit(candidate.pid());
                    let (receipt, _) = self.consume_semantic_admission(candidate, prepared, permit);
                    lane.deliver_admission_receipt(receipt);
                }
            }
            // Without an acquisition handle at this commit (no
            // active capture lane): the standing unavailable
            // disclosure the installed consumer recognizes records
            // once per pass; scan-pinned fallback stands.
            if !handle_present {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: NATIVE_OWNER_UNAVAILABLE_SUBJECT.into(),
                    reason: NATIVE_OWNER_UNAVAILABLE_REASON.into(),
                    budget: None,
                    units: None,
                });
            }
            // Native owner activation and refresh: commit staged
            // owners under their borrowed final-sample permits. A
            // commit requires both its member permit and a complete
            // transaction (the outcome gates the fence); a missing
            // permit reports the member-precise reason, a permitted
            // member of an incomplete transaction the fence reason
            // (activations by name, refreshes silently — periodic
            // work retries next pass, while a permit-missing refresh
            // refuses by name at any outcome). At most one scoped
            // commit per transaction, shared by activations first and
            // refreshes after: each commit replaces the whole engine
            // state, so a further permitted member defers
            // deterministically to a later pass with its staged state
            // released.
            let transaction_complete = collection.proves_its_share();
            #[cfg(test)]
            scoped_commit_gate_test::notify(scoped_commit_gate_test::Phase::GateSampled);
            let mut commits_used = 0;
            for staged in staged_owners {
                let permit = collection.permit(staged.pid);
                match (permit, transaction_complete) {
                    (Some(permit), true) => {
                        if commits_used >= SCOPED_OWNER_COMMITS_PER_TRANSACTION {
                            self.abandon_staged_native_owner(
                                staged.caller,
                                staged.pid,
                                staged.owner,
                                Some(&staged.lease),
                                ActivationDelay::Deferred.reason(),
                            );
                        } else {
                            commits_used += 1;
                            self.commit_staged_native_owner(staged, &permit, &verdicts, *now_ns);
                        }
                    }
                    (None, _) => {
                        self.abandon_staged_native_owner(
                            staged.caller,
                            staged.pid,
                            staged.owner,
                            Some(&staged.lease),
                            "the final-sample permit was not granted; scan-pinned fallback retained",
                        );
                    }
                    (Some(_), false) => {
                        self.abandon_staged_native_owner(
                            staged.caller,
                            staged.pid,
                            staged.owner,
                            Some(&staged.lease),
                            "the cgroup transaction did not complete; scan-pinned fallback retained",
                        );
                    }
                }
            }
            let mut lost_owners = BTreeSet::new();
            for staged in staged_refreshes {
                let permit = collection.permit(staged.pid);
                #[cfg(test)]
                scoped_commit_gate_test::notify(
                    scoped_commit_gate_test::Phase::RefreshPermitPolled,
                );
                match (permit, transaction_complete) {
                    (Some(permit), true) => {
                        if commits_used >= SCOPED_OWNER_COMMITS_PER_TRANSACTION {
                            self.release_staged_native_refresh(staged);
                        } else {
                            commits_used += 1;
                            let caller = staged.caller;
                            let lost = self.commit_scoped_native_refresh(
                                staged,
                                &permit,
                                &verdicts,
                                *now_ns,
                                &mut invalidated_owners,
                            );
                            if lost && collection.proves_its_share() {
                                allowed_callers.remove(&caller);
                                lost_owners.insert(caller);
                            }
                        }
                    }
                    (None, _) => {
                        // A permit missing while nothing failed: the
                        // member itself ended or was moved. It no longer
                        // stands, so withdraw its admission
                        // standing for this pass's teardown. A
                        // permit refused through latched
                        // cancellation or work exhaustion leaves
                        // the outcome non-complete and marks
                        // nobody; that is work state, not a lost
                        // member, and never an exec change.
                        let still_complete = collection.proves_its_share();
                        let caller = staged.caller;
                        self.abandon_scoped_native_refresh(
                            caller,
                            staged.pid,
                            staged.owner,
                            Some(&staged.lease),
                            if still_complete {
                                "the final-sample permit was not granted"
                            } else {
                                "the final-sample permit was not granted; prior owner facts retained"
                            },
                            &mut invalidated_owners,
                        );
                        if still_complete {
                            allowed_callers.remove(&caller);
                            lost_owners.insert(caller);
                        }
                    }
                    (Some(_), false) => {
                        self.release_staged_native_refresh(staged);
                    }
                }
            }
            // Suspend owners the complete transaction left behind
            // (absent members, retired callers, proven exec changes,
            // admitted members lost at their later permit proof)
            // before the tail revision: release mutates engine
            // facts. Poll the current outcome here, after every
            // returning commit/refusal check above: permit and
            // proof charges inside the loop can latch cancellation
            // or work exhaustion after the pre-loop sample, and a
            // transaction no longer complete suspends nobody.
            if collection.proves_its_share() {
                // Who only waits for its turn keeps what it had.
                allowed_callers.extend(self.callers_of(collection.waiting()));
                // What the pass that looked at them showed stands until the
                // turn of their part comes again.
                for caller in self.callers_of(collection.elsewhere()) {
                    self.semantic_tail.stands_unchanged(caller);
                }
                self.suspend_absent_scoped_owners(
                    &allowed_callers,
                    &invalidated_owners,
                    &lost_owners,
                    *now_ns,
                );
            }
            debug_assert!(
                !self.engine.scoped_refresh_in_progress(),
                "no scoped refresh candidate flag survives the publication"
            );
            // Preparation dirtied engine facts after the first tail
            // whether or not any activation committed: revise through
            // the non-unwinding handler before revisions are cut.
            self.revise_engine_tail_after_scoped_owners();
            let outcome = collection.outcome(); // final cancellation/deadline poll
            self.cgroup_pass.count_left(collection.left());
            self.cgroup_pass.note_headless(collection.headless());
            // A shared-work stop with genuine resumable progress records no
            // terminal verdict below: the per-pass view already names the
            // continuation, and the live terminal gap does. Only stalls
            // without resumable progress enter the terminal history.
            let translated = matches!(
                outcome,
                ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
                    CgroupIncomplete::WorkLimit
                ))
            ) && self
                .cgroup_pass
                .file_facts()
                .scan_progress_totals()
                .is_some();
            // Not silent: counted until a complete walk follows.
            self.cgroup_pass.walked(
                collection.whole_scope(),
                collection.round_ends(),
                translated,
            );
            if scan_only {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: OPERATOR_STOP_PARTIAL_SCAN_GAP_SUBJECT.into(),
                    reason: format!(
                        "operator stop cut pass-0 short after {} member(s) scanned; \
                         rows are scan-only, counts not attached",
                        scoped_scan_callers,
                    ),
                    budget: None,
                    units: None,
                });
            } else if outcome != ScopedCollectionOutcome::Complete {
                cgroup_share_proven = collection.proves_its_share();
                if !cgroup_share_proven {
                    allowed_callers.clear();
                }
                let nobody_waits = self.looked_rows.all_looked()
                    && match outcome {
                        ScopedCollectionOutcome::Incomplete(
                            ScopedCollectionGap::NotAllLookedAt,
                        ) => true,
                        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::PartOfScope) => {
                            self.cgroup_pass.first_round_done()
                        }
                        _ => false,
                    };
                // Who left has a counted row of its own.
                let only_left = outcome
                    == ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::MembersLeft);
                if !translated && !nobody_waits && !only_left {
                    let row = RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "cgroup scope transaction incomplete".into(),
                        reason: outcome.reason().into(),
                        budget: None,
                        units: None,
                    };
                    if matches!(
                        outcome,
                        ScopedCollectionOutcome::Incomplete(
                            ScopedCollectionGap::NotAllLookedAt
                                | ScopedCollectionGap::PartOfScope
                                | ScopedCollectionGap::Membership(CgroupIncomplete::WorkLimit)
                        )
                    ) {
                        // The passes that follow go on where this one ended.
                        self.record_until_next_look(row);
                    } else {
                        self.registry.record_gap(row);
                    }
                }
            } else {
                cgroup_share_proven = true;
            }
            // A prior binding is not current membership. Suspend failed
            // members and cut their live operations before any queued owner
            // receipt/call can regain current standing in finalization.
            self.suspend_semantic_scope_except(&allowed_callers);
        }
        // Provisional adjudication runs at the end of the commit's catalog
        // work, before any semantic input stages: suppression needs a
        // complete publication's proof, never less.
        self.adjudicate_provisional_unscanned(cgroup_share_proven);
        Ok(PublicationCompletion {
            cgroup: publishing_cgroup,
            events: scoped_events,
            admitted: scoped_admitted,
            scan_callers: scoped_scan_callers,
        })
    }

    pub(super) fn publish_registry(
        &mut self,
        joint: Option<(
            &crate::semantics_objects::journal::joint_audit::IngestedJointQuantum,
            &crate::attach::SessionDrainProducers,
        )>,
    ) -> Result<usize> {
        let registry_applied = if let Some(recorder) = self.diag.recorder() {
            let adapter = &self.adapter;
            let mut observer = |count: CountPublication| {
                let mut record = DiagnosticRecord::new(DiagnosticKind::Publication);
                record.caller = Some(count.caller.0);
                if let Some(caller) = adapter.record(count.caller) {
                    record.pid = Some(caller.pid);
                    record.incarnation = Some(u64::from(caller.incarnation));
                }
                record.module = count.module.map(|module| module.0);
                record.staged = Some(count.staged);
                record.base = Some(count.base);
                record.edge_total = count.edge_total;
                // The registry mutation has no genuine raw pair/read reference.
                record.reason = Some(DiagnosticReason::ContextUnavailable);
                record.context_unavailable = true;
                recorder.record(record);
            };
            if let Some((frame, producers)) = joint {
                self.registry.apply_joint_publication(
                    &mut self.joint_capture,
                    frame,
                    producers,
                    Some(&mut observer),
                )?
            } else {
                self.registry.publish_with_count_observer(
                    Some(&mut observer),
                    self.joint_capture.ledger_mut(),
                )
            }
        } else if let Some((frame, producers)) = joint {
            self.registry.apply_joint_publication(
                &mut self.joint_capture,
                frame,
                producers,
                None,
            )?
        } else {
            self.registry
                .publish_with_ledger(self.joint_capture.ledger_mut())
        };
        Ok(registry_applied)
    }

    pub(super) fn finish_publication_context(
        &mut self,
        completion: PublicationCompletion,
        registry_applied: usize,
    ) -> BatchReceipt {
        self.finalize_pending_counts();
        if let Some((mut collection, now_ns)) = completion.cgroup {
            collection.observe_publication(
                completion.admitted,
                completion.scan_callers,
                self.attach_set.len(),
            );
            let parts = collection.parts_after();
            let (state, outcome) = collection.finish();
            let completed = CgroupCompletion {
                state,
                outcome,
                events: completion.events,
                admitted: completion.admitted,
                scan_callers: completion.scan_callers,
                progress: self.cgroup_pass.file_facts().scan_progress_totals(),
                resume: self.cgroup_pass.file_facts().resume_observation(),
            };
            self.cgroup_pass.pass_completed(completed, parts);
            // A cgroup-scope capture opens the same native lane, so its
            // pass seam releases departed native state exactly like the
            // classic catalog seam. The transaction has just completed;
            // nothing in this pass still reads the pruned evidence.
            self.prune_departed_native_state(now_ns);
        }
        self.synchronize_caller_metadata(crate::discovery::caller_registry::now_ns());
        BatchReceipt {
            engine_facts: self.engine.publish.revision(),
            engine_published: self.engine.publish.published_revision(),
            registry_facts: self.registry.facts_revision(),
            registry_published: self.registry.published_revision(),
            registry_applied,
        }
    }

    /// The physical tail and registry share the actual publication boundary.
    pub(crate) fn commit_batch(&mut self, engine_changed: bool) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, None, None, None)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    pub(crate) fn commit_batch_with_semantics(
        &mut self,
        engine_changed: bool,
        lane: Option<&mut AttestedSemanticLane>,
    ) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, lane, None, None)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    /// Commit with the pass's native image-acquisition handle
    /// threaded from the active capture lane: scoped owner
    /// preparation acquires fresh observations through it before
    /// the final membership sample, and the coordinator retains
    /// nothing once the call returns. `None` (no active capture
    /// lane at this commit) keeps scan-pinned fallback with the
    /// standing unavailable disclosure.
    pub(crate) fn commit_batch_with_acquisition(
        &mut self,
        engine_changed: bool,
        lane: Option<&mut AttestedSemanticLane>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, lane, None, acquisition)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    /// The single publication entrypoint dispatches retries before engine,
    /// cgroup, semantic finalizer or observer preparation can repeat.
    pub(super) fn commit_batch_inner(
        &mut self,
        engine_changed: bool,
        mut lane: Option<&mut AttestedSemanticLane>,
        joint: Option<semantics::JointCommitInput<'_>>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress> {
        self.prearm_watch.look_at_named_paths();
        if let Some(joint) = joint {
            return self.commit_joint_publication_inner(joint);
        }
        if self.publication_pending() {
            bail!("an unfinished Joint publication must resume its original frame");
        }
        let completion =
            self.prepare_physical_publication(engine_changed, lane.as_deref_mut(), acquisition)?;
        // Poll the EVENTS ring-loss counter on every plain commit, so a
        // rise discloses in the same publication instead of staying
        // silent. A failed read only delays disclosure: the counter is
        // cumulative and the last good value stands.
        if let Some(lane) = lane.as_deref_mut() {
            self.poll_and_disclose_events_ring_loss(lane);
            self.poll_and_disclose_length_stash_loss(lane);
        }
        self.finalize_semantic_batches(lane);
        let applied = self.publish_registry(None)?;
        Ok(JointCommitProgress::Published(
            self.finish_publication_context(completion, applied),
        ))
    }
}
