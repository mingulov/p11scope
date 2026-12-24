//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// One step of the last rounds: the last reading may bring calls for many
    /// pairs, and [`Self::reconcile_count_eligibility`] visits only a few in
    /// one call. True while a round goes on; both stops repeat it before the
    /// counting ends, because nothing is added afterwards.
    ///
    /// The first round visits every pair once. A pair of a process that still
    /// runs may wait for the ownership index, which moves on with each step,
    /// so further rounds follow for as long as they help: each has time for a
    /// whole turn of the index and then for a visit to every pair.
    pub(crate) fn place_last_counts(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
    ) -> bool {
        let pairs = self.recovery.recovery_order.len();
        let mut round = self.recovery.last_round.unwrap_or(LastRound {
            left: pairs,
            open: None,
        });
        if round.left > 0 {
            let visited =
                self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
            round.left = if visited == 0 {
                0
            } else {
                round.left.saturating_sub(visited)
            };
        }
        if round.left == 0 {
            let open = self.pairs_with_open_calls();
            let index = &self.pairs.count_ownership;
            let rebuilding = index.is_rebuilding();
            if open > 0 && (rebuilding || round.open.is_none_or(|before| open < before)) {
                round.left = pairs + index.turn();
            }
            round.open = (!rebuilding).then_some(open);
        }
        self.recovery.last_round = Some(round);
        round.left > 0
    }

    /// Pairs with calls that are not in their rows yet.
    fn pairs_with_open_calls(&self) -> usize {
        self.recovery
            .recoveries
            .iter()
            .filter(|(key, recovery)| {
                let held = self.pairs.pair_counts.get(key);
                held.is_some_and(|held| held.count > recovery.watermark)
            })
            .count()
    }

    /// Returns how many pairs it visited.
    ///
    /// One top-level call shares a single visit/query allowance. Reserved proof
    /// work prevents a large observation/index rebuild from starving later pairs.
    pub(in crate::discovery::engine::inventory_coordinator) fn reconcile_count_eligibility(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        budget: &mut RecoveryWorkBudget,
    ) -> usize {
        budget.limit_visits(64);
        self.pairs
            .count_ownership
            .advance(&self.attach_set, &self.registry, budget);
        budget.limit_visits(128);
        let mut serviced = 0;
        while budget.remaining() >= 48 && serviced < self.recovery.recovery_order.len() {
            let key = self.recovery.recovery_order[self.recovery.recovery_cursor];
            self.recovery.recovery_cursor =
                (self.recovery.recovery_cursor + 1) % self.recovery.recovery_order.len();
            serviced += 1;
            // 16 existing exact target/count/caller/pin/domain guards plus 32
            // fixed receipt resolution operations, including refused branches.
            // The allowance is reserved once, never refilled for another pair.
            budget.spend(48);
            let Some(recovery) = self.recovery.recoveries.remove(&key) else {
                continue;
            };
            let held = self.pairs.pair_counts.get(&key).map(|held| held.read);
            // A recovery that can never suspend settles here instead of
            // cancelling into a live target: a Dropped or pruned pair
            // (never publishes), or any pair whose caller record is gone
            // (folded or otherwise forgotten). Suspending either would
            // rewrite the staged base to a watermark, strand a live
            // target naming a dead caller that never prunes, block a
            // fresh recovery, and clobber any revived pair every pass.
            let live = matches!(
                self.pairs.pair_targets.get(&key),
                Some(
                    PairTarget::Bound { .. }
                        | PairTarget::Pending { .. }
                        | PairTarget::Suspended { .. }
                )
            );
            if !live || self.adapter.record(recovery.caller).is_none() {
                self.settle_pair_recovery(key, recovery, held, None);
                continue;
            }
            let mut recovery = recovery;
            let ownership = self
                .pairs
                .count_ownership
                .ordinary_view(recovery.caller, key.object);
            let candidate = ownership
                .candidate
                .cloned()
                .unwrap_or(CurrentCandidates::Unknown);
            let continuing = matches!(&candidate, CurrentCandidates::Sole { epoch, .. } if recovery.epoch == Some(*epoch));
            let ordinary = matches!(&candidate, CurrentCandidates::Sole { module, .. }
                if !recovery.blocked && self.registry.module_id_for(module) == Some(recovery.carrier)
                    && !recovery.recovered
                    && (recovery.epoch.is_none() || recovery.epoch_pending && continuing)
                    && recovery.ordinary_checkpoint != 0
                    && recovery.ordinary_checkpoint == ownership.sequence);
            // Copied before the mutable diagnostic call below: the
            // same-carrier resume arm re-baselines to it.
            let current_sequence = ownership.sequence;
            self.diagnostic_ownership(
                key,
                &mut recovery,
                &candidate,
                ownership.revocation_cause,
                ownership.last_cause,
                ownership.raw_sequence,
            );
            let mut work = ReceiptWork::new();
            work.spend(3); // ordinary source/checkpoint guards within the fixed reservation
            let was_refused = recovery.receipt_refused;
            recovery.normalize_reads(
                &self.pairs.count_ownership.receipt_view(recovery.caller),
                continuing || ordinary,
                &mut work,
            );
            if !was_refused && recovery.receipt_refused {
                if let Some(recorder) = self.diag.recorder() {
                    record_recovery_refusal(
                        recorder,
                        &self.adapter,
                        key,
                        &mut recovery,
                        DiagnosticReason::CountInvalid,
                    );
                }
                self.registry.record_gap(RegistryGap {
                    caller: Some(recovery.caller), module: None, pid: None,
                    subject: "count retirement earlier read invariant refused".into(),
                    reason: "a late earlier equivalent read contradicts a finalized boundary; history remains immutable and future retirement attribution is refused".into(), budget: None,
                    units: None,
                });
            }
            let live = self
                .adapter
                .record(recovery.caller)
                .filter(|record| {
                    !record.retired
                        && self.adapter.live_id(record.pid) == Some(recovery.caller)
                        && self
                            .adapter
                            .live_pin(record.pid)
                            .is_some_and(|(_, pin)| self.adapter.source().still_the_same(pin))
                })
                .cloned();
            // A clean exit excuses only the liveness leg: the caller's death
            // ends observation, it does not unprove the sole owner. Refusals,
            // domain loss and capture loss still cancel.
            let exit_clean = self.retirement_exit_clean(key, &recovery);
            // Native service ticks run between catalog reconciliations. A
            // dead original pin can therefore precede the adapter's Exited
            // classification. Keep an unarmed ordinary pair pending until
            // that classification, rather than permanently treating this
            // scheduling race as an ownership change. This stages no count
            // and grants no current-image proof. Every independent
            // refusal below still cancel, even before another catalog pass.
            // After the stop no pass follows: the count's own key decides.
            let last_calls_own = self.last_calls_are_its_own(key, &recovery);
            let classification_pending = live.is_none()
                && (!self.stop.is_stopped() || last_calls_own)
                && self.tie_is_settled(key, &recovery)
                && self.adapter.record(recovery.caller).is_some_and(|record| {
                    !record.retired
                        && self.adapter.live_id(record.pid) == Some(recovery.caller)
                        && self.adapter.live_pin(record.pid).is_some()
                });
            let original_exit_history = (exit_clean || classification_pending)
                && self.original_pid_exit_matches(key, &recovery);
            let canceled = recovery.receipt_refused
                || (live.is_none() && !exit_clean && !classification_pending)
                || !self.binder.domain_active(key.image.domain())
                || self.coverage.capture().is_some_and(|capture| {
                    capture.stopped
                        || (capture.unproven.is_some() && !original_exit_history)
                        || self
                            .attach_set
                            .endpoint(recovery.endpoint)
                            .is_none_or(|endpoint| {
                                endpoint.object.index() != key.object
                                    || capture.changed_objects.contains(&endpoint.object)
                            })
                });
            if canceled {
                let reason = if recovery.receipt_refused {
                    DiagnosticReason::CountInvalid
                } else if self
                    .coverage
                    .capture()
                    .is_some_and(|capture| capture.stopped)
                {
                    DiagnosticReason::CaptureStopped
                } else if self
                    .coverage
                    .capture()
                    .is_some_and(|capture| capture.unproven.is_some())
                {
                    DiagnosticReason::CaptureLoss
                } else {
                    DiagnosticReason::IdentityChanged
                };
                self.cancel_retirement_candidate(key, &mut recovery, held, reason);
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            // A process whose end is known counts the same way: its last calls
            // may have been read before the end was known, and the counters
            // report a count only once.
            if (exit_clean || classification_pending && last_calls_own)
                && held.is_some_and(|held| held.count > recovery.watermark)
                && let Some(module) = self.sole_bound_module(key)
            {
                self.resume_deferred_count(key, &mut recovery, &module, held);
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            // After the stop no look follows that could settle whose these calls
            // are. Name them on this visit: each step visits few rows, and the
            // counting may end before the next one.
            if self.stop.is_stopped()
                && (exit_clean || classification_pending)
                && held.is_some_and(|held| held.count > recovery.watermark)
                && !self.generic_predecessor(key, &recovery)
            {
                self.cancel_retirement_candidate(
                    key,
                    &mut recovery,
                    held,
                    DiagnosticReason::SharedOwner,
                );
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            if classification_pending {
                self.diagnostic_recovery_wait(
                    key,
                    &mut recovery,
                    DiagnosticReason::IdentityChanged,
                    held,
                );
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            let predecessor = self.generic_predecessor(key, &recovery);
            let CurrentCandidates::Sole {
                module,
                epoch,
                scan,
            } = candidate
            else {
                let deferred = self
                    .pairs
                    .count_ownership
                    .deferred(recovery.caller, key.object);
                let reason = if deferred {
                    DiagnosticReason::ScanIncomplete
                } else if matches!(candidate, CurrentCandidates::Shared) {
                    DiagnosticReason::SharedOwner
                } else {
                    DiagnosticReason::OwnershipUnknown
                };
                // A clean exit excuses this cancel too: the caller's death
                // ends observation, it does not unprove the sole owner,
                // and the pair stays Bound so the terminal read can still
                // place through the ordinary confirmed-arm proof. Any
                // genuine recovery (epoch, block, refusal) still cancels
                // above; an unprovable terminal read simply does not place.
                if !exit_clean
                    && !self
                        .pairs
                        .count_ownership
                        .deferred(recovery.caller, key.object)
                    && (recovery.blocked || recovery.deferred_count || recovery.epoch.is_some())
                {
                    self.cancel_retirement_candidate(key, &mut recovery, held, reason);
                } else {
                    self.diagnostic_recovery_wait(key, &mut recovery, reason, held);
                }
                self.recovery.recoveries.insert(key, recovery);
                continue;
            };
            if ordinary {
                if predecessor {
                    self.recovery.recoveries.insert(key, recovery);
                    continue;
                }
                if recovery.deferred_count || recovery.epoch_pending {
                    self.resume_deferred_count(key, &mut recovery, &module, held);
                } else {
                    recovery.clear_reads();
                }
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            if recovery.epoch != Some(epoch) {
                let selected = recovery.take_read(&scan, &mut work);
                if let Some(read) = recovery.fence.take() {
                    recovery.withheld_through = recovery.withheld_through.max(read.count);
                }
                recovery.epoch = Some(epoch);
                recovery.scan = Some(
                    selected
                        .as_ref()
                        .map_or_else(|| scan.clone(), |tag| tag.scan.clone()),
                );
                recovery.fence = selected.map(|tag| tag.read);
                recovery.sighting = None;
                recovery.deferred_count = true;
                recovery.epoch_pending = true;
            } else if recovery.fence.is_none()
                && let Some(selected) = recovery.take_read(&scan, &mut work)
            {
                // The bounded current summary established this continuing
                // logical epoch, including any unrelated global revision.
                recovery.fence = Some(selected.read);
                if recovery
                    .scan
                    .as_ref()
                    .is_none_or(|old| selected.scan.started_ns() < old.started_ns())
                {
                    recovery.scan = Some(selected.scan);
                }
            }
            // Ownership selection above may coexist with old generic handles.
            // It changes neither their generation/target nor any H/D disposition.
            if predecessor {
                self.diagnostic_recovery_wait(
                    key,
                    &mut recovery,
                    DiagnosticReason::PendingPublication,
                    held,
                );
                self.diagnostic_recovery_selection(key, &mut recovery, false);
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            // Same-carrier resolution with withheld growth no fence can
            // select: transient revisions churned the epoch scan (stale
            // checkpoint) but the carrier never changed and the caller
            // is live. Historical reads split by anchor order (post-scan
            // stages, predating discloses); the held cumulative read
            // stages on mapping-stability alone. Either way the window
            // resumes instead of gap-flushing whole, then the recovery
            // re-baselines so ordinary growth continues. Selectable
            // tags keep the fenced migration path (it owns reads it can
            // prove); genuine changes (other carriers, dead callers,
            // refused reads) keep the stock path below. A live fence
            // keeps it too, and so does a settled binder proof:
            // Proven stages this pass and Rejected cancels. Only a
            // pending proof resumes here.
            // Fail-closed incarnation proof (unreadable sides veto);
            // liveness, reuse (held pin), exec successors and capture
            // loss are already guarded by live/canceled.
            let live_generation = live.as_ref().is_some_and(|record| {
                scan_generation_proves_caller(
                    record.start_time,
                    record.exe.as_ref(),
                    scan.generation(),
                )
            });
            let fence_idle = recovery
                .fence
                .is_none_or(|fence| fence.count <= recovery.watermark);
            // Mirror take_read exactly: when it could select a tag for
            // this scan, the fenced migration owns the reads.
            let fenceable = recovery
                .pending_reads
                .iter()
                .flatten()
                .any(|tag| tag.scan.equivalent(&scan));
            // The binder proof is pending (or no sighting exists yet):
            // Proven means the stock path stages this pass and
            // Rejected means it cancels; only a pending proof wedges
            // while the carrier and incarnation stay live.
            let proof_pending = recovery.sighting.as_ref().is_none_or(|sighting| {
                matches!(
                    self.binder.check_current_binding(sighting),
                    CurrentBindingCheck::Pending
                )
            });
            let resumable = live_generation
                && !recovery.receipt_refused
                && fence_idle
                && !fenceable
                && proof_pending
                && self.registry.module_id_for(&module) == Some(recovery.carrier);
            if resumable {
                let base_since = match self.pairs.pair_targets.get(&key) {
                    Some(
                        PairTarget::Bound { base_since, .. }
                        | PairTarget::Pending { base_since, .. }
                        | PairTarget::Suspended { base_since, .. },
                    ) => *base_since,
                    // Live targets only reach here; settled pairs
                    // continue above.
                    _ => 0,
                };
                let tags: Vec<PairCount> = recovery
                    .pending_reads
                    .iter()
                    .flatten()
                    .map(|tag| tag.read)
                    .collect();
                let (split_base, split_since, split_top) = split_withheld_growth(
                    recovery.watermark,
                    base_since,
                    &tags,
                    held,
                    scan.finished_ns(),
                );
                if split_top.is_some_and(|top| top.count > split_base) && budget.spend(12) {
                    let top = split_top.expect("eligible growth");
                    let caller = recovery.caller;
                    let watermark = recovery.watermark;
                    self.diagnostic_withheld(
                        key,
                        &recovery,
                        watermark,
                        split_base,
                        DiagnosticReason::SoleOwner,
                        None,
                    );
                    self.name_uncounted_calls(caller, watermark, split_base, "");
                    // Re-baseline to ordinary-pending BEFORE staging so
                    // the resumed window stages under an Ordinary origin:
                    // no binding proof is needed for same-carrier,
                    // live-caller, anchor-ordered growth.
                    recovery.ordinary_checkpoint = current_sequence;
                    recovery.deferred_count = false;
                    recovery.blocked = false;
                    recovery.epoch = None;
                    recovery.epoch_pending = false;
                    recovery.sighting = None;
                    // The fence (if any) stays: a consumed fence is
                    // inert evidence of the disclosed prefix, and a
                    // live one belongs to the migration that set it
                    // (live fences never reach here). Either way the
                    // staged window re-roots past it via the
                    // watermark, never by rewriting it. Consumed
                    // tags clear (their counts are staged or disclosed);
                    // the fence and the discarded bound stay untouched.
                    for slot in &mut recovery.pending_reads {
                        *slot = None;
                    }
                    recovery.watermark = split_base;
                    recovery.withheld_through = split_base;
                    self.bump_placement_generation(key);
                    // Only rebind when staging actually queued; on refusal
                    // the held read retries next pass. Either way the
                    // staged absolute advances past the resumed window so
                    // the ordinary arms cannot re-stage it whole (that
                    // would borrow the disclosed predating prefix); a
                    // refused rebind that skipped this would silently
                    // lose growth the staged absolute claims as covered.
                    // Suspended targets carry no staged absolute and have
                    // no restage path; the arm retries them via held.
                    if self.stage_pending_count(
                        key,
                        caller,
                        std::slice::from_ref(&module),
                        top,
                        split_since,
                        split_base,
                    ) {
                        self.pairs.pair_targets.insert(
                            key,
                            PairTarget::Pending {
                                caller,
                                modules: vec![module.clone()],
                                staged: top.count,
                                staged_ns: top.anchor_ns,
                                endpoint: recovery.endpoint,
                                base: split_base,
                                base_since: split_since,
                            },
                        );
                    } else if let Some(
                        PairTarget::Bound {
                            staged, staged_ns, ..
                        }
                        | PairTarget::Pending {
                            staged, staged_ns, ..
                        },
                    ) = self.pairs.pair_targets.get_mut(&key)
                    {
                        *staged = (*staged).max(top.count);
                        *staged_ns = top.anchor_ns;
                    }
                    self.recovery.recoveries.insert(key, recovery);
                    continue;
                }
            }
            if recovery.epoch_pending {
                self.bump_placement_generation(key);
                self.suspend_recovery(key, &mut recovery);
                recovery.epoch_pending = false;
                recovery.deferred_count = false;
            }
            // Classify surviving full current candidates BEFORE D conversion.
            // A later detached11 cannot consume valid new-epoch10 at rollover.
            if let Some(read) = recovery.fence {
                if recovery.discarded_through <= read.count {
                    // This actually saved obsolete prefix precedes the full
                    // source-validated boundary. H is independent old history.
                    recovery.withheld_through =
                        recovery.withheld_through.max(recovery.discarded_through);
                }
                // A qualifying full tag/selected epoch independently proves
                // current sampled continuation. D above it supplies no loss.
                recovery.discarded_through = recovery.watermark;
                if recovery.withheld_through > read.count
                    && recovery.withheld_through > recovery.watermark
                {
                    // Independently unknown H contradicts this candidate. All
                    // affected future claims are revoked before true loss.
                    recovery.fence = None;
                    recovery.withhold_reads();
                    recovery.withheld_through =
                        recovery.withheld_through.max(recovery.discarded_through);
                    recovery.discarded_through = recovery.watermark;
                    self.registry.record_gap(RegistryGap {
                        caller: Some(recovery.caller), module: None, pid: None,
                        subject: "count retirement candidate revoked".into(),
                        reason: "independently unknown historical coverage crosses the retained candidate after genuine revocation; future recovery needs a new actual advancing read".into(),
                        budget: None,
                        units: None,
                    });
                }
            } else {
                // All conditional tags are detached from this new current
                // authority and no full surviving candidate claims their range.
                recovery.withheld_through =
                    recovery.withheld_through.max(recovery.discarded_through);
                recovery.discarded_through = recovery.watermark;
            }
            self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::SoleOwner);
            let scan = recovery
                .scan
                .as_ref()
                .expect("epoch owns its original scan")
                .clone();
            let record = live.expect("checked live caller");
            if record.start_time != scan.generation().start_time
                || record.exe != scan.generation().exe
                || record.first_seen_ns > scan.started_ns()
            {
                self.cancel_retirement_candidate(
                    key,
                    &mut recovery,
                    held,
                    DiagnosticReason::IdentityChanged,
                );
                self.recovery.recoveries.insert(key, recovery);
                continue;
            }
            if recovery.sighting.is_none() {
                if !budget.query() {
                    self.recovery.recoveries.insert(key, recovery);
                    continue;
                }
                let request = CurrentBindingRequest {
                    caller: recovery.caller,
                    pid: record.pid,
                    image: key.image,
                    exec_id: key.exec,
                };
                match self
                    .binder
                    .sight_current_binding(request, &self.adapter, identity)
                {
                    Ok(sighting) => {
                        if sighting.sighted_ns() > scan.finished_ns() {
                            recovery.sighting = Some(sighting);
                        }
                    }
                    Err(reason) => match classify_recovery_sighting_refusal(reason) {
                        RecoverySightingRefusal::Wait => {
                            self.diagnostic_recovery_wait(
                                key,
                                &mut recovery,
                                DiagnosticReason::BindingUnproven,
                                held,
                            );
                        }
                        RecoverySightingRefusal::Cancel => {
                            // A failed completion clock also supplies no authority.
                            // Preserve history, but never retry a rejected read as
                            // though its original identity proof merely waited.
                            self.cancel_retirement_candidate(
                                key,
                                &mut recovery,
                                held,
                                diagnostic_binding_reason(reason),
                            );
                            self.recovery.recoveries.insert(key, recovery);
                            continue;
                        }
                    },
                }
            }
            // Selection above retained an unproven candidate only. A genuine
            // post-scan sighting now permits classifying the saved prefix and
            // first-read uncertainty. Allocation still waits for Proven horizons.
            if recovery.sighting.is_some()
                && let Some(read) = recovery.fence.filter(|read| {
                    read.count > recovery.watermark
                        && read.retirement_usable
                        && read.anchor_ns > scan.finished_ns()
                })
            {
                self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::SoleOwner);
                self.diagnostic_withheld(
                    key,
                    &recovery,
                    recovery.watermark,
                    read.count,
                    DiagnosticReason::AwaitingFence,
                    Some(read),
                );
                self.name_uncounted_calls(recovery.caller, recovery.watermark, read.count, "");
                recovery.watermark = read.count;
                recovery.withheld_through = recovery.watermark;
                self.suspend_recovery(key, &mut recovery);
            }
            let proof = recovery
                .sighting
                .as_ref()
                .map(|sighting| self.binder.check_current_binding(sighting));
            self.diagnostic_recovery_selection(
                key,
                &mut recovery,
                matches!(proof, Some(CurrentBindingCheck::Proven)),
            );
            if let Some(CurrentBindingCheck::Rejected(reason)) = proof {
                self.cancel_retirement_candidate(
                    key,
                    &mut recovery,
                    held,
                    diagnostic_binding_reason(reason),
                );
            }
            let stage = matches!(proof, Some(CurrentBindingCheck::Proven))
                && recovery.fence.is_some()
                && held
                    .is_some_and(|held| held.count > recovery.watermark && held.retirement_usable);
            if !stage && !matches!(proof, Some(CurrentBindingCheck::Rejected(_))) {
                let reason = if recovery.fence.is_none() {
                    DiagnosticReason::AwaitingFence
                } else if !matches!(proof, Some(CurrentBindingCheck::Proven)) {
                    DiagnosticReason::BindingUnproven
                } else if held.is_some_and(|held| !held.retirement_usable) {
                    DiagnosticReason::CountInvalid
                } else {
                    DiagnosticReason::AwaitingFence
                };
                self.diagnostic_recovery_wait(key, &mut recovery, reason, held);
            }
            self.recovery.recoveries.insert(key, recovery);
            if stage && self.recovery_is_current(key, epoch) {
                let held = held.expect("stage has held observation");
                let recovery = self
                    .recovery
                    .recoveries
                    .get(&key)
                    .expect("retained recovery");
                let caller = recovery.caller;
                let base = recovery.watermark;
                let since = recovery.fence.expect("stage has fence").anchor_ns;
                if self.stage_pending_count(
                    key,
                    caller,
                    std::slice::from_ref(&module),
                    held,
                    since,
                    base,
                ) {
                    self.recovery
                        .recoveries
                        .get_mut(&key)
                        .expect("retained recovery")
                        .watermark = held.count;
                }
            }
        }
        serviced
    }
}
