//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Refuse the final receiver only after its actual disposal is retained.
    #[cfg(test)]
    pub(crate) fn reference_refuse_joint_finish_publication_once(&mut self) {
        self.refuse_joint_finish_publication_once = true;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn take_cgroup_completion(&mut self) -> Option<CgroupCompletion> {
        self.completed_cgroup.take()
    }

    /// A physical success only transfers the original H0 Arc. A new
    /// semantic binding still requires this destination's accepted owner
    /// scan, provider receipt, and current scope guard.
    pub(super) fn publish_semantic_successor(
        &mut self,
        destination: CallerId,
        custody: Option<semantics::SemanticHandoffCustody>,
    ) {
        let Some(custody) = custody else {
            return;
        };
        let Some(record) = self.adapter.record(destination) else {
            self.semantic_admission_refused(destination, "no_live_caller");
            return;
        };
        let (pid, incarnation, generation) = (
            record.pid,
            record.incarnation,
            crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            },
        );
        let pending_exact = self
            .pending_successors
            .values()
            .filter(|pending| {
                pending
                    .semantic
                    .as_ref()
                    .is_some_and(|semantic| semantic.is_exact())
            })
            .count();
        if let Some(reason) = self.semantic_bindings.publish_successor(
            custody,
            destination,
            pid,
            incarnation,
            generation,
            pending_exact,
        ) {
            self.semantic_admission_refused(destination, &reason.to_string());
        }
    }

    pub(crate) fn publication_pending(&self) -> bool {
        self.joint_publication.is_some() || self.registry.publication_pending()
    }

    /// The standing Joint publication as one value: whether the
    /// coordinator holds its publication context, and the registry
    /// half's phase.
    pub(crate) fn joint_publication_phase(&self) -> JointPublicationPhase {
        JointPublicationPhase {
            context: self.joint_publication.is_some(),
            registry: self.registry.joint_phase(),
        }
    }

    /// Abandon an unfinished Joint publication the driver can no
    /// longer resume (its machine latched after preparing, or a
    /// terminal path holds its lane), so the exit-hold abandon
    /// commit and every later plain commit proceed past it.
    /// Stranded semantic batches resolve first (a Prepared batch
    /// drains S1-direct and mints its H3; a Collected batch drops
    /// through the audited path). Total over every phase (see
    /// [`Self::abandon_joint_publication_inner`]): afterwards nothing
    /// is pending. The abandon stages its named loss gap; nothing
    /// pending is a quiet no-op.
    pub(crate) fn abandon_unfinished_joint_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        frame: Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum>,
        reason: String,
    ) -> JointAbandonRecord {
        self.abandon_joint_publication_inner(Some(lane), frame, reason)
    }

    /// The same total abandon for a standing publication no lane owns
    /// any more (the terminal owner's last arm): no lane can resolve
    /// stranded semantic batches, so they stay for the plain
    /// finalizer, and the record says so.
    pub(crate) fn abandon_ownerless_joint_publication(
        &mut self,
        reason: String,
    ) -> JointAbandonRecord {
        self.abandon_joint_publication_inner(None, None, reason)
    }

    /// The one abandon over every phase combination, with no
    /// wildcard arm:
    /// - nothing pending: a quiet no-op;
    /// - the publication context alone: released with nothing applied;
    /// - an unapplied registry phase (either target flag): cancelled;
    /// - an applied phase whose targets bound, with its own original
    ///   frame: finished through that frame's abandon disposal;
    /// - any other applied phase (targets never bound because the
    ///   binding allocation refused, or no frame, or a foreign one):
    ///   finished from the registry's own record
    ///   ([`CallerRegistry::finish_abandoned_joint_publication`]).
    ///   Rolling the apply back is not possible without losing or
    ///   misattributing what it applied, and binding targets at
    ///   teardown would retry the very allocation that refused.
    ///
    /// Every arm that resolves something stages the named gap; the
    /// reason gains a clause for the shapes the old abandon left
    /// standing, so the loss names its state.
    fn abandon_joint_publication_inner(
        &mut self,
        lane: Option<&mut AttestedSemanticLane>,
        frame: Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum>,
        reason: String,
    ) -> JointAbandonRecord {
        let lane_owned = lane.is_some();
        // Stranded batches resolve first: the phase and the frame
        // evidence are read after the drain, so the match below acts
        // on the state the drain left.
        if self.publication_pending()
            && let Some(lane) = lane
        {
            self.abandon_stranded_semantic_batches(lane);
        }
        let phase = self.joint_publication_phase();
        let source = match frame {
            None => JointFrameSource::Missing,
            Some(frame) => match self.registry.joint_frame_matches(&frame) {
                true => JointFrameSource::Matching(frame),
                false => JointFrameSource::Foreign(frame),
            },
        };
        let evidence = source.evidence();
        let (outcome, applied, clause) = match phase.registry {
            RegistryJointPhase::Absent => {
                drop(source);
                match phase.context {
                    false => {
                        return JointAbandonRecord {
                            phase,
                            evidence,
                            lane_owned,
                            outcome: JointAbandonOutcome::NothingPending,
                        };
                    }
                    true => (JointAbandonOutcome::ContextReleased, 0, None),
                }
            }
            RegistryJointPhase::UnappliedUnbound | RegistryJointPhase::UnappliedBound => {
                drop(source);
                self.registry.cancel_unapplied_joint_publication();
                (JointAbandonOutcome::CancelledUnapplied, 0, None)
            }
            RegistryJointPhase::AppliedBound => match source {
                JointFrameSource::Matching(frame) => {
                    let disposed = frame.abandon_unfinished();
                    match self
                        .registry
                        .finish_joint_publication(&mut self.joint_capture, &disposed)
                    {
                        Ok(applied) => (JointAbandonOutcome::FinishedThroughFrame, applied, None),
                        Err(refusal) => {
                            drop(refusal);
                            (
                                JointAbandonOutcome::FinishedFromRecord,
                                self.registry
                                    .finish_abandoned_joint_publication(&mut self.joint_capture),
                                Some("its frame finish refused"),
                            )
                        }
                    }
                }
                JointFrameSource::Foreign(frame) => {
                    drop(frame);
                    (
                        JointAbandonOutcome::FinishedFromRecord,
                        self.registry
                            .finish_abandoned_joint_publication(&mut self.joint_capture),
                        Some("its frame did not match"),
                    )
                }
                JointFrameSource::Missing => (
                    JointAbandonOutcome::FinishedFromRecord,
                    self.registry
                        .finish_abandoned_joint_publication(&mut self.joint_capture),
                    Some("its frame was not retained"),
                ),
            },
            RegistryJointPhase::AppliedUnbound => {
                drop(source);
                (
                    JointAbandonOutcome::FinishedFromRecord,
                    self.registry
                        .finish_abandoned_joint_publication(&mut self.joint_capture),
                    Some("it applied before its seal targets bound"),
                )
            }
        };
        if let Some(pending) = self.joint_publication.take() {
            let _ = self.finish_publication_context(pending.completion, applied);
            drop(pending._storage);
        }
        let reason = match clause {
            Some(clause) => format!("{reason}; {clause}"),
            None => reason,
        };
        self.note_scope_gap("unfinished joint publication abandoned".to_string(), reason);
        debug_assert!(
            !self.publication_pending(),
            "the total abandon leaves nothing pending"
        );
        JointAbandonRecord {
            phase,
            evidence,
            lane_owned,
            outcome,
        }
    }

    /// Complete a posed coordinator-half publication the way a
    /// finish completes its context (a scripted publishing finish
    /// poll's stand-in). Returns whether one stood.
    #[cfg(test)]
    pub(crate) fn complete_posed_joint_publication_for_test(&mut self) -> bool {
        match self.joint_publication.take() {
            Some(pending) => {
                let _ = self.finish_publication_context(pending.completion, 0);
                true
            }
            None => false,
        }
    }

    /// Pose a coordinator-half pending Joint publication (no registry
    /// phase): the hold twin's wedge stand-in. Real registry-pending
    /// shapes are driven by the joint fixtures instead.
    #[cfg(test)]
    pub(crate) fn pose_pending_joint_publication_for_test(&mut self) {
        let storage = self
            .registry
            .reserve_semantic_storage(std::mem::size_of::<PendingJointPublication>())
            .expect("the test publication lease fits its budget");
        self.joint_publication = Some(PendingJointPublication {
            completion: PublicationCompletion {
                cgroup: None,
                events: Vec::new(),
                admitted: 0,
                scan_callers: 0,
            },
            cut_barrier: None,
            finish: None,
            _storage: storage,
        });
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
        self.complete_scanned.clear();
        let mut publishing_cgroup = self.pending_cgroup.take();
        let mut scoped_events = Vec::new();
        let mut scoped_semantic_successors = Vec::new();
        let mut scoped_admitted = 0;
        let mut scoped_scan_callers = 0;
        let mut cgroup_proof_complete = false;
        if let Some((collection, now_ns)) = &mut publishing_cgroup {
            // Data-always scan-only: an operator stop
            // during the first pass publishes the members it actually
            // scanned, without end-sample permits or native attach. Later
            // passes keep the trailing discard (results already exist).
            let scan_only_observed = collection.scan_only_observed();
            let scan_only = collection.outcome()
                == ScopedCollectionOutcome::Cancelled(
                    crate::scope::inventory_cgroup::CollectionStop::OperatorStop,
                )
                && self.passes == 1
                && self.adapter.len() == 0
                && !scan_only_observed.is_empty();
            // Dead custody can never re-enter: release those handoffs
            // before the transaction prepares anything.
            self.release_dead_handoffs();
            // At most one held handoff commits per pid in a transaction.
            let mut handoff_pids = BTreeMap::new();
            for (old, pending) in &self.pending_successors {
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
                    // Handoff members never take the ordinary fresh-open
                    // path: verify the held handoff against current truth
                    // and require the walk to show its current image.
                    // Anything unproven here stays held silently for a
                    // fresher walk; only terminal refusals consume.
                    let Some(pending) = self.pending_successors.get(&old) else {
                        continue;
                    };
                    let verified = self.verify_pending_successor(pending);
                    let (mint_start, mint_exe) = (pending.mint_start, pending.mint_exe.clone());
                    if let Err(failure) = verified {
                        self.pending_successors.remove(&old);
                        collection.preparation_failed();
                        scoped_events.push(CallerEvent::AdmitFailed {
                            pid,
                            reason: failure.reason,
                            budget: failure.budget,
                        });
                        continue;
                    }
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
                let Some(preparation) = collection.preparation(pid) else {
                    continue;
                };
                match self.adapter.prepare_scoped_caller(&preparation) {
                    Ok(pin) => {
                        prepared.insert(pid, pin);
                    }
                    Err(failure) => {
                        collection.preparation_failed();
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
                        #[cfg(feature = "custody-diag")]
                        let diag = self.diagnose_scoped_custody(
                            attempt.caller,
                            lane.domain(),
                            prepared
                                .values()
                                .find(|pin| pin.existing() == Some(attempt.caller)),
                        );
                        self.semantic_custody_unproven(
                            attempt.caller,
                            #[cfg(feature = "custody-diag")]
                            diag,
                        );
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
                    let (activations, mut refreshes): (Vec<_>, Vec<_>) = owner_candidates
                        .into_iter()
                        .partition(|(_, caller, _)| !self.owners.contains_key(caller));
                    let staged = self.prepare_scoped_native_owners(activations, &work, &mut *acq);
                    // Refresh preparation runs only when no activation
                    // was staged: the pass's one scoped commit then
                    // belongs to the activation, and the refresh waits
                    // silently for a later pass.
                    let refreshes = if staged.is_empty() {
                        refreshes.sort_by_key(|(pid, caller, _)| {
                            let serviced = self
                                .owners
                                .get(caller)
                                .and_then(|owner| self.engine.inventory_refresh_epochs(*owner).ok())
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
                let Some(pending) = self.pending_successors.remove(&old) else {
                    continue;
                };
                let Some(permit) = collection.permit(pid) else {
                    self.pending_successors.insert(old, pending);
                    continue;
                };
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
                Self::note_exit_clocks_incomparable(
                    &mut self.exit_clocks_comparable,
                    &mut self.binder,
                );
            }
            scoped_scan_callers = allowed.len();
            collection.observe_allowed(&allowed);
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
                        Ok(absorbed) => {
                            self.note_setup_endpoints(&lowering.plan, &absorbed);
                            Some(absorbed)
                        }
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
                    if self.scan_mint_requested {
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
            // The prepared guard has been consumed/dropped, so ordinary staging
            // can borrow the coordinator again. It performed no provider reads.
            for (new, semantic) in scoped_semantic_successors.drain(..) {
                self.publish_semantic_successor(new, Some(semantic));
            }
            self.apply_reconcile_events(&scoped_events, *now_ns);
            let verdicts =
                absorbed.map_or_else(BTreeMap::new, |absorbed| self.record_absorbed(absorbed));
            self.project_catalog(&catalog, &verdicts, *now_ns);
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
            let transaction_complete = collection.outcome() == ScopedCollectionOutcome::Complete;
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
                            if lost && collection.outcome() == ScopedCollectionOutcome::Complete {
                                allowed_callers.remove(&caller);
                                lost_owners.insert(caller);
                            }
                        }
                    }
                    (None, _) => {
                        // A permit missing while the transaction
                        // is still complete was lost after the
                        // final sample (earlier loss already
                        // incompleted it): the member no longer
                        // stands, so withdraw its admission
                        // standing for this pass's teardown. A
                        // permit refused through latched
                        // cancellation or work exhaustion leaves
                        // the outcome non-complete and marks
                        // nobody; that is work state, not a lost
                        // member, and never an exec change.
                        let still_complete =
                            collection.outcome() == ScopedCollectionOutcome::Complete;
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
            if collection.outcome() == ScopedCollectionOutcome::Complete {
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
                allowed_callers.clear();
                // A shared-work stop with genuine resumable progress
                // records no terminal verdict here: the per-pass view
                // already names the continuation, and the live terminal
                // gap does. Only stalls without resumable progress
                // enter the terminal history.
                let translated = matches!(
                    outcome,
                    ScopedCollectionOutcome::Incomplete(
                        crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                            crate::scope::inventory_cgroup::CgroupIncomplete::WorkLimit
                        )
                    )
                ) && self.cgroup_file_facts.scan_progress_totals().is_some();
                if translated {
                    // Not silent: counted until a complete walk follows.
                    self.walk_incomplete_passes = self.walk_incomplete_passes.saturating_add(1);
                } else {
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "cgroup scope transaction incomplete".into(),
                        reason: outcome.reason().into(),
                        budget: None,
                        units: None,
                    });
                }
            } else {
                cgroup_proof_complete = true;
                // A complete walk saw the whole scope again: earlier
                // cut-short walks are covered from here on.
                self.walk_incomplete_passes = 0;
            }
            // A prior binding is not current membership. Suspend failed
            // members and cut their live operations before any queued owner
            // receipt/call can regain current standing in finalization.
            self.suspend_semantic_scope_except(&allowed_callers);
        }
        // Provisional adjudication runs at the end of the commit's catalog
        // work, before any semantic input stages: suppression needs a
        // complete publication's proof, never less.
        self.adjudicate_provisional_unscanned(cgroup_proof_complete);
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
        let registry_applied = if let Some(recorder) = &mut self.diagnostics {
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
        if let Some((collection, now_ns)) = completion.cgroup {
            collection.observe_publication(
                completion.admitted,
                completion.scan_callers,
                self.attach_set.len(),
            );
            let (state, outcome) = collection.finish();
            self.completed_cgroup = Some(CgroupCompletion {
                state,
                outcome,
                events: completion.events,
                admitted: completion.admitted,
                scan_callers: completion.scan_callers,
                progress: self.cgroup_file_facts.scan_progress_totals(),
                resume: self.cgroup_file_facts.resume_observation(),
            });
            // A cgroup-scope capture opens the same native lane, so its
            // pass seam releases departed native state exactly like the
            // classic catalog seam. The transaction has just completed;
            // nothing in this pass still reads the pruned evidence.
            self.prune_departed_native_state(now_ns);
        }
        self.synchronize_caller_metadata(crate::discovery::caller_registry::now_ns());
        BatchReceipt {
            engine_facts: self.engine.facts_revision,
            engine_published: self.engine.published_facts_revision,
            registry_facts: self.registry.facts_revision(),
            registry_published: self.registry.published_revision(),
            registry_applied,
        }
    }
}
