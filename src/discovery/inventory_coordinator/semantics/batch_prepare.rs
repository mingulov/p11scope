//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(super) fn prepare_semantic_batch(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        batch: crate::inventory_semantics::SemanticBatch,
        floor: Option<u64>,
    ) -> Option<PreparedSemanticBatch> {
        let domain = batch.domain();
        if self.joint_domain.has_ended(domain) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic batch refused for an ended domain".into(),
                reason: "the domain's semantic authority ended permanently; \
                     the batch was refused through the audited path"
                    .into(),
                budget: None,
                units: None,
            });
            let dropped = DroppedCalls::of(batch.outcomes());
            self.publish_refused_batch_negatives(batch);
            self.publish_drop_shed(lane, domain, "ended_domain", dropped);
            return None;
        }
        if domain != lane.domain() {
            // Defensive: staging enforces the domain match, so this
            // is unreachable; if it ever fires the batch drops as
            // foreign, counted with its family.
            let births = Self::drained_batch_births(&batch);
            self.joint_births.joint_birth_funnel.dropped_foreign_session = self
                .joint_births
                .joint_birth_funnel
                .dropped_foreign_session
                .saturating_add(births);
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic batch refused for a foreign domain".into(),
                reason: "the batch names another lane domain; it was dropped \
                     through the audited path without staging"
                    .into(),
                budget: None,
                units: None,
            });
            self.record_semantic_drop(&batch);
            return None;
        }
        self.accept_bound_after_loss(domain);
        let observed_ns = batch.observed_ns();
        let batch_awaiting = batch.awaiting_floor();
        let batch_shed = batch.shed_floor();
        let batch_exhausted = batch.exhausted();
        let (outcomes, current, negatives) = batch.into_parts();
        // Receipts: presence proves H0 association either way; only the
        // lane owner's validation admits coverage.
        let mut coverages = Vec::new();
        let mut cut = Vec::new();
        let mut validation = crate::semantic_capture::TickReport::default();
        // A check that was cut short is repeated after the others, as long
        // as the pass has time for it.
        let mut waiting: std::collections::VecDeque<_> = current.iter().collect();
        while let Some(receipt) = waiting.pop_front() {
            self.observe_proven_image(receipt);
            // A late provider can first appear in this SAME collected batch,
            // before its NoteMapping is applied. Borrow only the frozen
            // physical label, then use the actual owner validator and the
            // ordinary promotion consumer. The original Current/New never
            // leaves `current` and validation negatives have ONE report owner.
            let context = self
                .semantic_bindings
                .find_by_image(receipt.domain(), receipt.image())
                .filter(|binding| {
                    !self.adapter.leader_exit_pending(binding.caller())
                        && binding.provider_for_endpoint(receipt.endpoint()).is_none()
                })
                .and_then(|binding| {
                    self.registry
                        .joint_current_provider_module(receipt, binding, lane.subset())
                        .map(|module| (binding.caller(), module))
                });
            let admission = context.map(|(caller, module)| {
                (
                    caller,
                    self.prepare_current_promotion_candidate(caller, receipt.domain()),
                    module,
                )
            });
            let validated = match admission {
                Some((_, Ok((candidate, reservation)), module)) => {
                    let result = lane.validate_current_for_provider(
                        receipt,
                        Some(module),
                        &mut validation,
                        |bytes| self.registry.reserve_semantic_storage(bytes),
                    );
                    match result {
                        Ok((coverage, provider)) => {
                            // Only the retained original collection supplies a
                            // cgroup permit. The final consume rechecks it;
                            // neither a mapping label nor scope_current grants it.
                            let permit = self
                                .joint_commit
                                .pending()
                                .and_then(|pending| pending.completion.cgroup.as_ref())
                                .and_then(|(collection, _)| collection.permit(candidate.pid()));
                            let _ = consume_current_admission(
                                &self.adapter,
                                &mut self.registry,
                                self.joint_capture.adapter(),
                                &mut self.semantic_bindings,
                                candidate,
                                receipt,
                                provider,
                                permit,
                            );
                            // Candidate/path temporaries drop before their
                            // existing reservation; retained provider copies own
                            // their separate original leases.
                            drop(reservation);
                            Ok(coverage)
                        }
                        Err(reason) => {
                            drop(candidate);
                            drop(reservation);
                            Err(reason)
                        }
                    }
                }
                Some((caller, Err(reason), _)) => {
                    self.semantic_admission_refused(caller, &reason.to_string());
                    lane.validate_current(receipt, &mut validation)
                }
                None => lane.validate_current(receipt, &mut validation),
            };
            match validated {
                Ok(coverage) => coverages.push(coverage),
                Err(CurrentReceiptRefusal::Deadline) if !lane.receipt_pass_over() => {
                    waiting.push_back(receipt);
                }
                // Costs only the calls that need it, named below.
                Err(CurrentReceiptRefusal::Deadline) => cut.push(receipt),
                Err(reason) => {
                    let code = crate::semantic_capture::current_receipt_refusal_code(reason);
                    // An audit refusal under the coverage latch names the
                    // latched trigger; every other refusal (and an audit
                    // refusal without a latch, e.g. exhaustion) keeps its
                    // bare code.
                    let text = match (reason, lane.coverage_failure_cause()) {
                        (CurrentReceiptRefusal::Audit, Some(cause)) => {
                            format!("{code} coverage-cause={cause}")
                        }
                        _ => code.to_string(),
                    };
                    let caller = self
                        .semantic_bindings
                        .find_by_image(receipt.domain(), receipt.image())
                        .map(|binding| binding.caller());
                    let pid = caller
                        .and_then(|caller| self.adapter.record(caller))
                        .map(|record| record.pid);
                    self.registry.record_gap(RegistryGap {
                        caller,
                        module: None,
                        pid,
                        subject: "semantic receipt refused".into(),
                        reason: text,
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        // Validation audits can consume a fault and resolve pending calls
        // even when the receipt refuses. Preserve those owned outcomes in
        // this publication; every negative below precedes all positives,
        // including coverage validated before a later receipt's fault.
        // The two producers are independently bounded. Consume their
        // negatives directly into H2's bounded ledger instead of spending
        // call capacity on them or truncating distinct negative scopes.
        let validation_outcomes = validation.into_outcomes();
        // Negatives first: lane facts, then H0 invalidations. Only
        // domain-wide facts advance the conversion barrier; the registry's
        // staged-before-positive order enforces narrower scopes. A cut
        // floor from the same publication fences queued calls first.
        let mut barrier: Option<u64> = floor;
        for negative in &negatives {
            match tail_loss_from_negative(domain, negative) {
                Some(Ok(loss)) => {
                    if let LaneNegative::CutBarrier { ordinal } = *negative {
                        barrier = Some(barrier.map_or(ordinal, |at: u64| at.max(ordinal)));
                    }
                    self.registry.note_instance_semantic_loss(loss);
                }
                Some(Err(reason)) => self.conversion_gap(None, reason),
                None => {
                    let LaneNegative::CollectionRefused { reason } = negative else {
                        continue;
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "semantic collection refused".into(),
                        reason: reason.code().into(),
                        budget: None,
                        units: None,
                    });
                }
            }
        }
        let mut calls = Vec::new();
        let mut shed_calls = 0usize;
        // The calls past that limit by the image that made them.
        let mut past_limit: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        // Unrouted sheds by finite reason label, for the aggregate gap
        // below. A Vec scan avoids new derives on the reason enums.
        let mut shed_reasons: Vec<(&'static str, u64)> = Vec::new();
        // Unrouted sheds whose records prove a caller other than every
        // bound Joint caller: disclosed under their own subject,
        // aggregated lane-wide across drains.
        let mut other_shed_reasons: Vec<(&'static str, u64)> = Vec::new();
        // The sheds that hold up no key history: those, and the calls of a
        // bound process whose own key history is refused.
        let mut disposed_sheds = 0u64;
        // The unrouted sheds by the image that made them.
        let mut shed_images: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        // JK-18: before the namespace's first binding, unrouted calls with
        // a known image are held (counted now, disclosed and disposed or
        // barriered when a binding or the stop resolves them).
        let holding = self.semantic_bindings.len() == 0
            && self
                .semantic_finalizer
                .as_ref()
                .is_some_and(|state| state.domain == domain && !state.bound_once);
        let mut stopped = false;
        // H3 disposition inputs collected across staging: every outcome
        // position this finalization disposes, the minimum shed
        // position, and whether any outcome lacked a position.
        let mut staged_positions: Vec<Option<u64>> = Vec::new();
        let mut shed_min: Option<u64> = None;
        let mut unpositioned = false;
        // Images whose shed calls proved another caller: the Joint journal
        // refuses them so their staging never holds a bound key's seal.
        let mut refuse_images: BTreeSet<(u64, u64)> = BTreeSet::new();
        // Shed-tap module resolutions cached per batch: one registry
        // scan per endpoint object, not per shed call.
        let mut init_objects: BTreeMap<PinnedObjectId, Option<ModuleId>> = BTreeMap::new();
        // JK-19b: shed-tainted images that bound/admitted within grace
        // lift their taint; their pre-bind sheds were sighted below any
        // future birth cut and stay first-observed / not attributed (the
        // Exec-to-attach fallback births above them). Only shed-taints
        // ever lift; contradiction taints and taint-overflow states
        // never do. The lift is event-driven (a binding or admission
        // of the exact image lifts at once) and expiry runs at the
        // pass advance, so no finalize-time clock read exists here;
        // the pass below only stamps fresh taints.
        for outcome in outcomes.into_iter().chain(validation_outcomes) {
            match outcome {
                TickOutcome::Call(call) => {
                    let token = call.token();
                    // Read the route before the move: a shed call's
                    // reason is disclosed through the aggregate gap.
                    // (A Joined call without a token cannot stage
                    // either; production always positions Joined calls.)
                    let shed_reason = match call.route() {
                        Route::Joined(_) => None,
                        Route::Unknown(reason) => Some(reason.label()),
                        Route::Pending => Some("pending"),
                    };
                    // Only consulted for unjoined calls below: a record
                    // proving another caller than every bound Joint
                    // caller disposes its position instead of barriering
                    // their history. It stays shed and disclosed. The
                    // refused-image proof covers the other caller that
                    // bound for S1 after its refusal: refused in the
                    // journal it can never hold Joint history, so its
                    // later sheds are still not a Joint caller's loss. With
                    // a history of its own they are, also when an old
                    // refusal of it is still marked. That process is known
                    // all the same: only an unbound one is told as another
                    // caller.
                    let sheds_here = shed_reason.is_some() && call.domain() == domain;
                    let unbound = sheds_here
                        && self
                            .semantic_bindings
                            .proves_unbound_caller(domain, call.image());
                    let other_caller = (sheds_here && {
                        let adapter = self.joint_capture.adapter();
                        let refused = |image: ImageIdentity| {
                            adapter.image_refused((image.task_cookie, image.exec_id))
                        };
                        unbound
                            || (!adapter.has_history_of(call.image().task_cookie)
                                && self.semantic_bindings.proves_refused_other_caller(
                                    domain,
                                    call.image(),
                                    refused,
                                ))
                    })
                    .then(|| (call.record().event.pid_tgid >> 32) as u32);
                    let call_image = call.image();
                    let cookie = call_image.task_cookie;
                    let call_pid = (call.record().event.pid_tgid >> 32) as u32;
                    // A shed `C_Initialize` still proves its module
                    // through its endpoint: read the tap facts before
                    // the consuming conversion below.
                    let shed_init = match (shed_reason.is_some(), call.endpoint()) {
                        (true, Some(endpoint)) => {
                            let event = &call.record().event;
                            Some((endpoint, event.slot, event.rv))
                        }
                        _ => None,
                    };
                    match CallEvidence::from_routed(call) {
                        Some(evidence) => {
                            if calls.len() < MAX_INSTANCES {
                                staged_positions.push(Some(evidence.token()));
                                calls.push(evidence);
                            } else {
                                shed_calls += 1;
                                *past_limit.entry((cookie, call_image.exec_id)).or_insert(0) += 1;
                                let at = evidence.token();
                                shed_min = Some(shed_min.map_or(at, |floor| floor.min(at)));
                            }
                        }
                        // Unjoined routes never stage: their positions
                        // are undisposable, so they shed.
                        None => {
                            // The shed tap reads the shed without
                            // consuming its disclosure: a proven
                            // `C_Initialize` probe counts its return on
                            // the endpoint's module.
                            if let Some((endpoint, slot, rv)) = shed_init
                                && module_init::init_slot_for_shed(
                                    lane.subset().plan(),
                                    slot,
                                    &endpoint,
                                )
                                && let Some(module) = self.init_module_for_object(
                                    lane.subset(),
                                    endpoint.object,
                                    &mut init_objects,
                                )
                            {
                                self.registry.note_module_init(module, rv);
                            }
                            // JK-18: before the first binding, a positioned
                            // call with a known image is disclosed and
                            // counted as today, but only its barrier is
                            // held until a binding can judge its caller.
                            let mut held = false;
                            if holding
                                && other_caller.is_none()
                                && cookie != 0
                                && let (Some(at), Some(label)) = (token, shed_reason)
                            {
                                let state = self
                                    .semantic_finalizer
                                    .as_mut()
                                    .expect("holding needs the live namespace");
                                held = state.pre_binding.hold(
                                    (cookie, call_image.exec_id),
                                    at,
                                    label,
                                    call_pid,
                                );
                                if !held {
                                    // Overflow: everything held barriers
                                    // now, and this call with it.
                                    let flushed = state.pre_binding.take();
                                    for (image, calls) in &flushed.images {
                                        *shed_images.entry(*image).or_insert(0) += calls;
                                    }
                                    shed_min = Some(
                                        shed_min
                                            .map_or(flushed.min, |floor| floor.min(flushed.min)),
                                    );
                                }
                            }
                            disposed_sheds += u64::from(other_caller.is_some());
                            let reasons = if unbound {
                                &mut other_shed_reasons
                            } else {
                                &mut shed_reasons
                            };
                            if shed_reason.is_some() && !unbound && cookie != 0 && !held {
                                *shed_images.entry((cookie, call_image.exec_id)).or_insert(0) += 1;
                            }
                            if let Some(label) = shed_reason {
                                match reasons.iter_mut().find(|(known, _)| *known == label) {
                                    Some((_, count)) => *count += 1,
                                    None => reasons.push((label, 1u64)),
                                }
                            }
                            // The call stays named for its own process; the
                            // histories of the others have no part in it.
                            let own_loss = shed_reason.is_some()
                                && other_caller.is_none()
                                && self.lost_before_its_history(domain, call_image);
                            match (token, other_caller) {
                                (Some(at), None) if own_loss => {
                                    staged_positions.push(Some(at));
                                    refuse_images.insert((cookie, call_image.exec_id));
                                }
                                // Another caller's lost call is disposed
                                // for the bound callers' history.
                                (Some(at), Some(_)) => {
                                    staged_positions.push(Some(at));
                                    refuse_images.insert((cookie, call_image.exec_id));
                                }
                                // Provisionally disposed: no bound key can
                                // seal yet, and a pending floor here would
                                // stall the publication that admits the
                                // first binding. The first binding's
                                // finalize barriers it late if it cannot
                                // prove another caller.
                                (Some(at), None) if held => staged_positions.push(Some(at)),
                                (Some(at), None) => {
                                    shed_min = Some(shed_min.map_or(at, |floor| floor.min(at)));
                                }
                                (None, _) => unpositioned = true,
                            }
                        }
                    }
                }
                TickOutcome::Invalidation(invalidation) => {
                    stopped |= matches!(invalidation.scope(), InvalidationScope::Stopped);
                    staged_positions.push(invalidation.position());
                    let image = match invalidation.scope() {
                        InvalidationScope::ImageRetired(image) => Some(*image),
                        InvalidationScope::File { image, .. } => Some(*image),
                        InvalidationScope::InstancesRetired { image, .. } => Some(*image),
                        _ => None,
                    };
                    let binding =
                        image.and_then(|image| self.semantic_bindings.find_by_image(domain, image));
                    match finalize_invalidation(
                        invalidation.scope(),
                        invalidation.position(),
                        domain,
                        binding,
                        &coverages,
                    ) {
                        Ok((losses, retirements)) => {
                            if matches!(
                                invalidation.scope(),
                                InvalidationScope::CoverageFailed
                                    | InvalidationScope::AuthorityExhausted
                                    | InvalidationScope::FaultEra
                                    | InvalidationScope::Stopped
                            ) && let Some(at) = invalidation.position()
                            {
                                barrier = Some(barrier.map_or(at, |b: u64| b.max(at)));
                            }
                            for loss in losses {
                                self.registry.note_instance_semantic_loss(loss);
                            }
                            for retirement in retirements {
                                self.registry.retire_instance(retirement);
                            }
                        }
                        Err(reason) => self.conversion_gap(None, reason),
                    }
                }
                TickOutcome::Other(other) => {
                    // Non-call records carry no instance decision, but
                    // finalization still disposes their positions.
                    staged_positions.push(other.position());
                }
            }
        }
        // Resolve the pre-binding hold at the first finalize that sees a
        // binding (or as loss at a stop before any binding). Any seal of a
        // bound key needs that finalize first, so the late barrier reaches
        // every seal that could certify past a held position.
        let bound = self.semantic_bindings.len() != 0;
        let mut resolved_other: Option<finalizer::PreBindingHold> = None;
        if let Some(state) = self
            .semantic_finalizer
            .as_mut()
            .filter(|state| state.domain == domain)
        {
            if bound {
                state.bound_once = true;
            }
            if bound || stopped {
                let held = state.pre_binding.take();
                if !held.is_empty() {
                    for (image, calls) in &held.images {
                        *shed_images.entry(*image).or_insert(0) += calls;
                    }
                    // Each held cookie resolves at the first binding:
                    // the bound caller's own (a binding or admission
                    // history holds it) dispose without barrier or
                    // refusal — the journal already disposed those
                    // records as fenced loss before any key existed;
                    // a provably other caller's dispose and refuse its
                    // image; anything else (unknown against this
                    // binding set) still barriers, fail closed.
                    let mut resolved = bound;
                    let mut any_own = false;
                    let mut other_images: Vec<(u64, u64)> = Vec::new();
                    if bound {
                        for (cookie, exec) in held.images.keys() {
                            let own = self.semantic_bindings.has_ticket(domain, *cookie)
                                || self.semantic_bindings.admission_images.values().any(
                                    |history| {
                                        history.domain == domain
                                            && history.image.task_cookie == *cookie
                                    },
                                );
                            if own {
                                any_own = true;
                            } else if self.semantic_bindings.proves_unbound_caller(
                                domain,
                                ImageIdentity {
                                    task_cookie: *cookie,
                                    exec_id: 0,
                                },
                            ) {
                                other_images.push((*cookie, *exec));
                            } else {
                                resolved = false;
                            }
                        }
                    }
                    if resolved {
                        refuse_images.extend(other_images);
                        // The resolution NOTE keeps its exact
                        // other-caller meaning (and count) only when
                        // the whole hold was other callers'.
                        if !any_own {
                            resolved_other = Some(held);
                        }
                    } else {
                        shed_min = Some(shed_min.map_or(held.min, |floor| floor.min(held.min)));
                    }
                }
            }
        }
        // JK-19: a process S1 proved to be another caller is refused in the
        // Joint journal: its staged entries drop and it never gains Joint
        // authority later (a later binding stays S1, named). An image the
        // journal already keys is left alone; its staging keeps holding
        // the seal, which the no-progress bound ends by name.
        // JK-19b: freshly refused images may still bind within the
        // admission owner's grace. Already-refused images (contradiction
        // taints, earlier sheds) never enter: only shed taints ever lift.
        if !refuse_images.is_empty() {
            let mut fresh: Vec<(u64, u64)> = Vec::new();
            {
                let adapter = self.joint_capture.adapter();
                for image in &refuse_images {
                    if !adapter.refusal_stands(*image) {
                        fresh.push(*image);
                    }
                }
            }
            {
                let adapter = self.joint_capture.adapter_mut();
                for image in &refuse_images {
                    adapter.refuse_other_caller_image(*image);
                }
            }
            if self
                .semantic_finalizer
                .as_ref()
                .is_some_and(|state| state.domain == domain)
            {
                self.await_acceptance(domain, fresh);
            }
        }
        if shed_calls != 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic call outcome capacity".into(),
                reason: format!("{shed_calls} calls refused at the bounded finalization limit"),
                budget: Some(BudgetRefusal {
                    resource: "semantic_call_outcomes",
                    limit: MAX_INSTANCES,
                    requested: MAX_INSTANCES + shed_calls,
                }),
                units: None,
            });
            self.name_lost_images(domain, past_limit, CallLoss::PastLimit);
        }
        let mut shed_total = 0u64;
        if !shed_reasons.is_empty() {
            let total: u64 = shed_reasons.iter().map(|(_, count)| count).sum();
            let labels: Vec<(String, u64)> = shed_reasons
                .iter()
                .map(|(label, count)| (label.to_string(), *count))
                .collect();
            // Aggregated: repeated drains sum into one counted row
            // per (subject, bindings), never one row per drain.
            self.registry.record_aggregated_unrouted(
                "semantic calls unrouted".into(),
                total,
                labels,
                self.semantic_bindings.len(),
            );
            shed_total = total;
        }
        if !other_shed_reasons.is_empty() {
            let total: u64 = other_shed_reasons.iter().map(|(_, count)| count).sum();
            let labels: Vec<(String, u64)> = other_shed_reasons
                .iter()
                .map(|(label, count)| (label.to_string(), *count))
                .collect();
            // Aggregated lane-wide: the per-drain single-owner
            // attribution is transient; the summed row names no
            // caller so every drain lands in one row.
            self.registry.record_aggregated_unrouted(
                "semantic calls unrouted from other callers".into(),
                total,
                labels,
                self.semantic_bindings.len(),
            );
            shed_total = shed_total.saturating_add(total);
        }
        self.registry.note_foreign_unrouted_calls(disposed_sheds);
        self.account_shed_calls(lane, domain, shed_total, shed_images);
        // Pre-binding sheds were disclosed (and counted) when shed; the
        // first binding proved them other callers', so their barrier is
        // released. Say so: a note, never a second count.
        if let Some(held) = resolved_other {
            let total: u64 = held.labels.iter().map(|(_, count)| count).sum();
            let caller = held
                .pid
                .flatten()
                .and_then(|pid| self.adapter.live_id(pid))
                .filter(|caller| self.semantic_bindings.get(*caller).is_none());
            self.registry.record_gap(RegistryGap {
                caller,
                module: None,
                pid: None,
                subject: PRE_BINDING_OTHER_CALLERS.into(),
                reason: format!(
                    "{total} calls shed before the first binding came from callers other than the {} bound callers; their history is kept",
                    self.semantic_bindings.len()
                ),
                budget: None,
                units: None,
            });
        }
        // Validated registrations second: every covered id registers.
        // Conversion borrows end before staging mutates the registry.
        let registration_start = self.registry.begin_joint_registrations();
        for coverage in &coverages {
            let staged: Vec<(
                CallerId,
                Result<
                    crate::discovery::caller_registry::instance_input::AdmittedInstance,
                    ConversionRefusal,
                >,
            )> = {
                let Some(binding) = self
                    .semantic_bindings
                    .find_by_image(coverage.domain(), coverage.image())
                    .filter(|binding| {
                        let caller = binding.caller();
                        // The calls it made before its exit need it too.
                        !self.adapter.leader_exit_pending(caller)
                            || calls.iter().any(|call: &CallEvidence| {
                                call.image() == coverage.image()
                                    && !self.leader_exit.withholds(
                                        &self.adapter,
                                        caller,
                                        call.call_ns(),
                                    )
                            })
                    })
                else {
                    continue;
                };
                let caller = binding.caller();
                // A retained image's calls were first observed at its
                // drain, passes before this batch: stamp the registration
                // then, so a fully joined post-attach burst does not
                // disclose a boundary gap it never crossed. Never postdate.
                let observed = lane
                    .retained_registration_ns(binding.image())
                    .map_or(observed_ns, |drained| drained.min(observed_ns));
                coverage
                    .instances()
                    .iter()
                    .map(|id| {
                        (
                            caller,
                            admit_registration_from_coverage(
                                coverage,
                                binding,
                                lane.subset(),
                                *id,
                                observed,
                                None,
                            ),
                        )
                    })
                    .collect()
            };
            for (caller, result) in staged {
                self.apply_staged_registration(caller, result);
            }
        }
        let registrations = self.registry.end_joint_registrations(registration_start);
        // Eligible calls last, in original position order.
        #[cfg(test)]
        lane.note_conversion_barrier(barrier);
        calls.sort_by_key(CallEvidence::token);
        let subset = lane.subset();
        // Joined init taps collected across conversion, applied
        // below: the map borrows the registry it would tap.
        let mut init_taps: Vec<(ModuleId, u64)> = Vec::new();
        // (image, file) per current admission: armed on the lane's
        // router after staging, so the key's next continued
        // observation mints the birth quantum the sighting slice
        // wasted. Kept beside the staged batch (the closure below
        // only borrows the lane through `subset`).
        let mut admitted_marks: Vec<(ImageIdentity, u32)> = Vec::new();
        // Diagnostic-only funnel beside the marks: admissions that
        // found no binding for their image. Counted here, armed on
        // the lane's router after staging like the marks.
        let mut binding_misses: u64 = 0;
        let mut without_binding: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        let staged: Vec<(
            Option<CallerId>,
            u64,
            Result<
                crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
                ConversionRefusal,
            >,
        )> = calls
            .into_iter()
            .map(|evidence| {
                let token = evidence.token();
                // A refused Joined `C_Initialize` still counts its
                // return on the endpoint's module: read the tap facts
                // before the consuming conversion below, mirroring the
                // shed tap.
                let joined_init = evidence.refused_init_facts();
                let found = self
                    .semantic_bindings
                    .find_by_image(evidence.domain(), evidence.image());
                let (caller, converted) = match found {
                    None => {
                        binding_misses = binding_misses.saturating_add(1);
                        let image = evidence.image();
                        *without_binding
                            .entry((image.task_cookie, image.exec_id))
                            .or_insert(0) += 1;
                        (None, Err(ConversionRefusal::Custody))
                    }
                    Some(binding) => {
                        let caller = binding.caller();
                        if self
                            .leader_exit
                            .withholds(&self.adapter, caller, evidence.call_ns())
                        {
                            (Some(caller), Err(ConversionRefusal::Custody))
                        } else {
                            let coverage = coverages.iter().find(|coverage| {
                                binding.scope_current()
                                    && coverage.domain() == evidence.domain()
                                    && coverage.image() == evidence.image()
                                    && coverage.instances().contains(&evidence.router())
                            });
                            let unproven = coverage.is_none()
                                && cut.iter().any(|receipt| {
                                    receipt.domain() == evidence.domain()
                                        && receipt.image() == evidence.image()
                                        && receipt.instances().contains(&evidence.router())
                                });
                            // Joined is historical evidence: a call without same-batch
                            // current proof (cached, quiet provider) still adds
                            // history-only API returns under a disclosed reason, never
                            // current continuity and never a re-proof.
                            let standing = match coverage {
                                Some(coverage) => CallStanding::Current(coverage),
                                None => CallStanding::Historical(InstanceReason::SemanticLoss),
                            };
                            let mut admitted = admit_call_from_evidence(
                                evidence, binding, subset, standing, barrier,
                            );
                            if unproven && let Ok(call) = &mut admitted {
                                call.lose_details(CallLoss::ReceiptCut);
                            }
                            // Current admissions only: historical calls never
                            // seal, so they arm no mint.
                            if admitted.is_ok()
                                && let Some(coverage) = coverage
                            {
                                admitted_marks
                                    .push((coverage.image(), coverage.endpoint().file_slot));
                            }
                            (Some(caller), admitted)
                        }
                    }
                };
                match converted.as_ref() {
                    // A converted `C_Initialize` taps the module roll-up:
                    // conversion proved the caller binding, the attested
                    // slot name and the provider module.
                    Ok(admitted) if admitted.s1_facts().function == module_init::C_INITIALIZE => {
                        if let Some(module) =
                            self.registry.module_id_for(admitted.provider_module())
                        {
                            init_taps.push((module, admitted.s1_facts().rv));
                        }
                    }
                    // A refused `C_Initialize` taps under the shed
                    // proof standard: the attested slot names it and the
                    // endpoint proves the module. The tap reads the
                    // refusal without consuming its disclosure: the
                    // staged entry still sheds with a conversion gap.
                    Err(_)
                        if let Some((endpoint, slot, rv)) = joined_init
                            && module_init::init_slot_for_shed(subset.plan(), slot, &endpoint)
                            && let Some(module) = self.init_module_for_object(
                                subset,
                                endpoint.object,
                                &mut init_objects,
                            ) =>
                    {
                        init_taps.push((module, rv));
                    }
                    _ => {}
                }
                (caller, token, converted)
            })
            .collect();
        for (module, rv) in init_taps {
            self.registry.note_module_init(module, rv);
        }
        for (image, file) in admitted_marks {
            lane.mark_admitted_for(image, file);
        }
        lane.note_admission_binding_misses_for(binding_misses);
        self.name_lost_images(domain, without_binding, CallLoss::RecordRefused);
        Some(PreparedSemanticBatch::new(
            domain,
            staged.into_iter().map(PreparedAdmission::new).collect(),
            current,
            registrations,
            PreparedH3 {
                negatives,
                staged_positions,
                awaiting_floor: batch_awaiting,
                shed_floor: batch_shed.into_iter().chain(shed_min).min(),
                exhausted: batch_exhausted || unpositioned,
            },
        ))
    }

    pub(super) fn finish_semantic_preparation(
        &mut self,
        prepared: PreparedSemanticBatch,
        stash_pending_floor: Option<u64>,
    ) {
        // Bug-catcher: every path decides or disposes births before
        // finishing. Any nonzero here is a funnel bug, never silent loss.
        if !prepared.birth_funnel_decided() {
            let drops = crate::semantic_capture::count_birth_receipts(prepared.current_receipts());
            self.joint_births.joint_birth_funnel.undecided_at_finish = self
                .joint_births
                .joint_birth_funnel
                .undecided_at_finish
                .saturating_add(drops);
        }
        let mut h3 = prepared.into_h3();
        let state = self
            .semantic_finalizer
            .as_mut()
            .expect("finalization retains the matching Session namespace");
        if let Some((floor, exhausted)) = state.pending_drop.take() {
            h3.shed_floor = Some(h3.shed_floor.map_or(floor, |at| at.min(floor)));
            h3.exhausted = h3.exhausted || exhausted;
        }
        let unpublished = state
            .pending_semantic
            .as_ref()
            .and_then(PendingSemanticBatch::min_outcome_position)
            .into_iter()
            .chain(stash_pending_floor)
            .min();
        let evidence =
            crate::semantics_objects::journal::H3DispositionEvidence::from_finalizer_batch(
                &h3.negatives,
                &h3.staged_positions,
                h3.awaiting_floor,
                h3.shed_floor,
                unpublished,
                h3.exhausted,
                &state.h3_last,
                state.h3_acked_below,
            );
        state.h3_last = evidence.clone();
        state.h3_pending = Some(evidence);
    }

    /// Apply one staged registration: admissions stage for commit,
    /// refusals mark the caller refused and disclose through the
    /// audited path, so the terminal counts never call the caller a
    /// timing miss.
    pub(super) fn apply_staged_registration(
        &mut self,
        caller: CallerId,
        result: Result<
            crate::discovery::caller_registry::instance_input::AdmittedInstance,
            ConversionRefusal,
        >,
    ) {
        match result {
            Ok(input) => self.registry.note_instance(input),
            Err(reason) => {
                self.registry.note_registration_refused(caller);
                self.conversion_gap(Some(caller), reason);
            }
        }
    }

    /// Finite conversion refusal through the audited path.
    pub(super) fn conversion_gap(&mut self, caller: Option<CallerId>, reason: ConversionRefusal) {
        self.registry.record_gap(RegistryGap {
            caller,
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: reason.code().into(),
            budget: None,
            units: None,
        });
    }

    /// Resolve a shed endpoint's object to its registry module
    /// through the conversion predicate (physical key plus retained
    /// digest), cached per batch in `cache`.
    fn init_module_for_object(
        &self,
        subset: &AttestedSubset,
        object: PinnedObjectId,
        cache: &mut BTreeMap<PinnedObjectId, Option<ModuleId>>,
    ) -> Option<ModuleId> {
        if let Some(known) = cache.get(&object) {
            return *known;
        }
        let module = self
            .registry
            .modules()
            .find(|record| subset.proves_provider_module(object, &record.key))
            .map(|record| record.id);
        cache.insert(object, module);
        module
    }
}
