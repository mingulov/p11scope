//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl JointCaptureOwner {
    /// Move the fixture's genuine sealed history and original ledger together.
    /// This test seam neither constructs a domain nor registers model authority.
    #[cfg(test)]
    pub(crate) fn from_existing_parts_for_test(
        adapter: JournalAdapter,
        model: ObjectSemantics,
    ) -> Self {
        Self {
            model,
            adapter,
            pending_void: None,
            void_cleanup: None,
            last_void_scope: None,
        }
    }

    /// Build the capture's owner over the registry's existing pool: the
    /// adapter takes policy limits with the pool's reserver behind its
    /// ledger, and the model starts empty. The ledger's table storage
    /// stays lazy: the first charge reserves it before allocating, so
    /// construction itself never refuses.
    pub(crate) fn new(limits: JournalLimits, reserver: SemanticResourceReserver) -> Self {
        Self {
            model: ObjectSemantics::new(),
            adapter: JournalAdapter::with_ledger(limits, StagingLedger::with_resources(reserver)),
            pending_void: None,
            void_cleanup: None,
            last_void_scope: None,
        }
    }

    /// Disjoint mutable access to the capture's adapter and model: the
    /// staged seal tick wires both at once, and H9 delivery runs model
    /// calls against the adapter's mutable ledger. Splitting through
    /// the owner keeps the one-ledger/one-model identity that separate
    /// whole-owner borrows cannot lend simultaneously.
    pub(crate) fn parts(&mut self) -> (&mut JournalAdapter, &mut ObjectSemantics) {
        (&mut self.adapter, &mut self.model)
    }

    /// A0 lens (R4): the capture's object model.
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::ModelLens {
        self.model.memory_lens()
    }

    /// The capture's one journal adapter (read side): raw collection
    /// binds producers and ingests through this identity.
    pub(crate) fn adapter(&self) -> &JournalAdapter {
        &self.adapter
    }

    /// The capture's one journal adapter (collection side).
    pub(crate) fn adapter_mut(&mut self) -> &mut JournalAdapter {
        &mut self.adapter
    }

    /// The capture's one reservation ledger (read side): the adapter's
    /// ledger, which every ledger-bearing publication shares.
    pub(crate) fn ledger(&self) -> &StagingLedger {
        self.adapter.ledger()
    }

    /// The capture's one reservation ledger (charge side): every
    /// ledger-bearing production publication borrows this, never a
    /// second ledger on that path.
    pub(crate) fn ledger_mut(&mut self) -> &mut StagingLedger {
        self.adapter.ledger_mut()
    }

    /// The storage a void prepays (`raw_disposition_storage_bound`).
    #[cfg(test)]
    pub(crate) fn void_storage_bound_for_test(&self) -> Option<usize> {
        super::super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
    }

    /// End Joint after a linked stream broke while ingesting (not by a
    /// raw disposal), so S1 can continue. The break may leave staged
    /// custody across the hole, so the lane is first brought to exactly
    /// the state a fenced loss leaves: staged unbounded abandonments
    /// preserved as permanent refusals, the consumed history fenced on
    /// every domain, all staged custody voided, the stream invalidated —
    /// but no key refused. The void delivers as fenced
    /// `IngestBreakLoss` fallback: staged calls replay as unknown-key
    /// rows, and later seals re-prove above the recorded fence;
    /// receipts cut below it never resume. The next collect then
    /// re-syncs above the fence,
    /// like any unlocalized loss. Both branches slice through the
    /// budget with resumable cursors and resume next tick when it
    /// exhausts. A watchdog scoped break takes the same path
    /// narrowed to its stuck session (fence, wipe and failure scope
    /// only; no invalidation, no re-sync, no global cut), and a
    /// stream break subsumes any pending scoped one. The void's
    /// storage is prepaid from the ledger's reserver as in
    /// `dispose_without_ingest`; a refusal keeps the fail-closed
    /// refusal and (for scoped breaks) the pending scope for retry.
    /// Returns whether the lane was voided; the caller then records
    /// the void's own gap ([`INGEST_BREAK_VOID_GAP`]) and takes the
    /// void's scope for the follow-up disposal.
    #[cfg(test)]
    pub(crate) fn void_ingest_break(&mut self) -> Result<bool, RawQuantumRefusal> {
        let started = self.start_void_ingest_break()?;
        if started {
            while !self.poll_void_cleanup(64).0 {}
        }
        Ok(started)
    }

    /// Start the ingest-break void, resumably. A stream void fences
    /// and invalidates at once, holds the fenced failure and its
    /// prepaid lease in `void_cleanup`, and starts the reservation
    /// sweep; a scoped void only begins its sliced recovery (fence,
    /// wipe and preserve work run in `poll_void_cleanup` slices).
    /// Returns whether a void started. A stream break aborts any
    /// scoped recovery in progress (its lease refunds on drop; the
    /// stream void subsumes the partial work) and subsumes any
    /// pending scoped break. Publication into `pending_void` waits
    /// for `poll_void_cleanup` to complete, as does collection.
    pub(crate) fn start_void_ingest_break(&mut self) -> Result<bool, RawQuantumRefusal> {
        if self.adapter.stream.is_invalidated()
            || self.adapter.stream.is_stopped()
            || self.adapter.stream.consumed_through() == u64::MAX
        {
            return Ok(false);
        }
        // A stream break aborts any scoped recovery in progress (its
        // lease refunds on drop; the stream void below subsumes the
        // partial fence/wipe/preserve work) and, after the same
        // preflight, subsumes any pending scoped break. The machine
        // never reaches here with a recovery standing (Voiding
        // always completes first), so the abort only defends
        // non-machine callers; the bounded test seam carries the
        // lane's lease-resizing takeover instead.
        if self.adapter.stream.is_broken() {
            self.adapter.voids.abort_recovery();
            let bytes = super::super::joint_audit::raw_disposition_storage_bound(
                &self.adapter,
                &self.model,
            )
            .ok_or(RawQuantumRefusal::Capacity)?;
            let lease = self
                .adapter
                .ledger
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map_err(RawQuantumRefusal::Resource)?;
            self.adapter.drop_scoped_break();
            let failure = self
                .adapter
                .void_ingest_break_start(&mut self.model, INGEST_BREAK_VOID_GAP);
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter
                .audit
                .note_failure(self.adapter.stream.consumed_through());
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.void_cleanup = Some(PendingVoid {
                failure,
                bytes,
                lease,
            });
            if !self.adapter.ledger.h8_void_pending() {
                self.publish_void_cleanup();
            }
            return Ok(true);
        }
        // Resume a scoped recovery in progress, or begin one from the
        // pending break. Observe the pending break while prepaying: a
        // refused preflight keeps the scope for retry instead of
        // dropping it, and neither break runs twice. Slices run in
        // `poll_void_cleanup`; the scope records at completion.
        if self.adapter.voids.recovering() {
            return Ok(true);
        }
        if !self.adapter.scoped_break_pending() {
            return Ok(false);
        }
        let bytes =
            super::super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
                .ok_or(RawQuantumRefusal::Capacity)?;
        let lease = self
            .adapter
            .ledger
            .resource_reserver()
            .ok_or(RawQuantumRefusal::ForeignLedger)?
            .reserve(bytes)
            .map_err(RawQuantumRefusal::Resource)?;
        // The lease exists: take the break the peek observed.
        let Some(break_scope) = self.adapter.take_scoped_break() else {
            // The peek held Some single-threaded; refund rather
            // than void without a scope if that ever changes.
            drop(lease);
            return Ok(false);
        };
        let upper = self.adapter.stream.consumed_through();
        let recovery = self
            .adapter
            .begin_scoped_recovery(break_scope, upper, bytes, lease);
        self.adapter.voids.stand_recovery(recovery);
        Ok(true)
    }

    /// End the key histories at the lost calls noted since the last audit, for
    /// at most `units` leaf units. Between ingest and audit the machine calls
    /// this until nothing is left: nothing can be sealed before, so a frame
    /// that is thrown away later takes no decision with it, and one half done
    /// is finished by the void of the next Idle. Returns whether all is done
    /// and the units spent.
    pub(crate) fn poll_lost_call_ends(
        &mut self,
        units: usize,
    ) -> Result<(bool, usize), RawQuantumRefusal> {
        if !self.adapter.voids.recovering() {
            if !self.adapter.voids.lost_calls_wait() {
                return Ok((true, 0));
            }
            let bytes = super::super::joint_audit::raw_disposition_storage_bound(
                &self.adapter,
                &self.model,
            )
            .ok_or(RawQuantumRefusal::Capacity)?;
            let lease = self
                .adapter
                .ledger
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map_err(RawQuantumRefusal::Resource)?;
            let recovery = self.adapter.begin_lost_call_recovery(bytes, lease);
            self.adapter.voids.stand_recovery(recovery);
        }
        Ok(self.poll_void_cleanup(units))
    }

    /// Whether histories still have to end at a lost call.
    pub(crate) fn lost_calls_open(&self) -> bool {
        self.adapter.lost_calls_open()
    }

    /// Drive the started void for at most `units` leaf units: the
    /// stream void's reservation sweep, or one scoped recovery's
    /// slices. Returns whether the void completed (and published)
    /// and the units spent.
    pub(crate) fn poll_void_cleanup(&mut self, units: usize) -> (bool, usize) {
        // The row work of a thrown away frame comes first: nothing is read
        // over half refused records.
        let mut budget = units;
        if self.adapter.rejection_pending() {
            let (adapter, model) = self.parts();
            if !adapter.drive_rejections(model, &mut budget) {
                return (false, units - budget);
            }
        }
        if self.adapter.voids.recovering() {
            let mut recovery = self
                .adapter
                .voids
                .take_recovery()
                .expect("a scoped recovery stands while polled");
            let done = loop {
                if budget == 0 {
                    break false;
                }
                let (adapter, model) = self.parts();
                if adapter.recover_scoped_slice(model, &mut recovery, &mut budget) {
                    break true;
                }
            };
            let spent = units - budget;
            if !done {
                self.adapter.voids.stand_recovery(recovery);
                return (false, spent);
            }
            self.finish_scoped_recovery(recovery);
            return (true, spent);
        }
        if self.void_cleanup.is_none() {
            return (true, units - budget);
        }
        let (done, spent) = self.adapter.void_ingest_break_poll(budget);
        if done {
            self.publish_void_cleanup();
        }
        (done, units - budget + spent)
    }

    /// Whether a started void still owns sweep or recovery work, or a thrown
    /// away frame left work on refused records.
    pub(crate) fn void_cleanup_pending(&self) -> bool {
        self.void_cleanup.is_some()
            || self.adapter.voids.recovering()
            || self.adapter.rejection_pending()
    }

    /// Whether a sliced scoped recovery stands: its Voiding visits
    /// charge per entry against the tick budget (so collection
    /// behind it sees the honest remainder), while stream sweeps
    /// keep the coarse visit credit.
    pub(crate) fn scoped_recovery_pending(&self) -> bool {
        self.adapter.voids.recovering() || self.adapter.rejection_pending()
    }

    /// Publish a completed void cleanup into `pending_void`, merging
    /// fences exactly as the synchronous void did.
    pub(super) fn publish_void_cleanup(&mut self) {
        let Some(cleanup) = self.void_cleanup.take() else {
            return;
        };
        self.carry_pending_void(cleanup);
    }

    /// Complete a sliced scoped recovery: build its failure (stuck
    /// domains only; no watermark, no invalidation, no global cut),
    /// record the scoped scope, and carry the void. A stream
    /// recovery completes with the fence-all scope, the stream
    /// watermark and the stream scope instead. Mirrors the
    /// completion tail of [`Self::void_ingest_break_bounded`]; keep
    /// the two in sync.
    pub(super) fn finish_scoped_recovery(&mut self, recovery: super::super::ScopedRecovery) {
        if recovery.stream {
            // The fence-all phase accumulated every domain in key
            // order; the failure scopes them without re-sorting.
            let failure = SealFailure {
                take_failed: None,
                scope: super::super::SealFailureScope::AffectedDomains(recovery.stream_scope),
                gap: INGEST_BREAK_VOID_GAP,
                effects: recovery.effects,
                h3_voided: None,
                fence: Some(recovery.upper),
            };
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter
                .audit
                .note_failure(self.adapter.stream.consumed_through());
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.carry_pending_void(PendingVoid {
                failure,
                bytes: recovery.bytes,
                lease: recovery
                    .lease
                    .expect("a break void carries its prepaid lease"),
            });
            return;
        }
        let mut domains: Vec<crate::semantics_objects::ObjectDomain> = recovery
            .scope
            .domains
            .iter()
            .filter_map(|key| {
                self.adapter.domains.key_states().get(key).map(|state| {
                    crate::semantics_objects::ObjectDomain::sealed(
                        &super::super::JournalDomainProof {
                            key: *key,
                            era: state.era,
                        },
                    )
                })
            })
            .collect();
        domains.sort();
        domains.dedup();
        let lost_calls = recovery.mode == super::super::RecoveryMode::LostCalls;
        if lost_calls && domains.is_empty() {
            return;
        }
        let failure = SealFailure {
            take_failed: None,
            scope: super::super::SealFailureScope::AffectedDomains(domains),
            gap: if lost_calls {
                JournalGap::H3Loss
            } else {
                INGEST_BREAK_VOID_GAP
            },
            effects: recovery.effects,
            h3_voided: None,
            fence: Some(recovery.upper),
        };
        if !lost_calls {
            self.last_void_scope = Some(JointVoidScope::Scoped);
        }
        self.carry_pending_void(PendingVoid {
            failure,
            bytes: recovery.bytes,
            lease: recovery
                .lease
                .expect("a break void carries its prepaid lease"),
        });
    }

    /// Drive one bounded void call through the caller's budget: the
    /// test seam over the start/poll void. On
    /// [`RecoveryProgress::Done`] the caller records the void's own
    /// gap ([`INGEST_BREAK_VOID_GAP`]) and takes the void's scope for
    /// the follow-up disposal; on `Yielded` it yields without
    /// collecting and resumes next tick. Production (the machine)
    /// uses [`Self::start_void_ingest_break`] plus
    /// [`Self::poll_void_cleanup`] and yields through its phases.
    #[cfg(test)]
    pub(crate) fn void_ingest_break_bounded(
        &mut self,
        budget: &mut usize,
    ) -> Result<RecoveryProgress, RawQuantumRefusal> {
        // A deferred adapter rejection (an unlocalized raw refusal not
        // yet driven by its negative frame, or one whose frame was
        // abandoned) finishes first under this budget: no collection
        // runs over half-refused staging. Its result waits for its frame.
        if self.adapter.rejection_pending() {
            let (adapter, model) = self.parts();
            if !adapter.drive_rejections(model, budget) {
                return Ok(RecoveryProgress::Yielded);
            }
        }
        if self.adapter.stream.is_invalidated()
            || self.adapter.stream.is_stopped()
            || self.adapter.stream.consumed_through() == u64::MAX
        {
            return Ok(RecoveryProgress::Done(false));
        }
        // A fresh stream break aborts any recovery in progress (its
        // lease refunds on drop; the stream void below subsumes the
        // partial fence/wipe/preserve work) and, after the same
        // preflight, subsumes any pending scoped break. An
        // in-progress stream recovery resumes instead: its break
        // flag stays set until the re-sync clears it (as before),
        // so resumption keys off the standing recovery, and the
        // invalidated short-circuit above plus the re-sync keep a
        // completed void from restarting.
        if self.adapter.stream.is_broken() {
            let resuming =
                matches!(self.adapter.voids.recovery(), Some(recovery) if recovery.stream);
            if !resuming {
                // A model-domain retirement the aborted recovery left
                // mid-rows still completes first (its refusal already
                // published), and the effects it already applied ride
                // the stream void's failure (they happened; their
                // consumers must see them). The partial fence/wipe work
                // is subsumed as before. The carried effects are paid
                // on top of the stream void's own bound.
                // Resize the aborted recovery's own lease before taking:
                // only the shortfall is charged (the replacement never
                // needs both leases at once), and a refusal hands the
                // held lease back so the aborted recovery (its applied
                // effects and its lease) stands for the retry.
                let carried_len = self
                    .adapter
                    .voids
                    .recovery()
                    .map_or(0, |aborted| aborted.effects.effects.len());
                let carried_bytes = carried_len
                    .checked_mul(2)
                    .and_then(|slots| {
                        slots.checked_mul(size_of::<crate::semantics_objects::ObjectEffect>())
                    })
                    .ok_or(RawQuantumRefusal::Capacity)?;
                let bytes = super::super::joint_audit::raw_disposition_storage_bound(
                    &self.adapter,
                    &self.model,
                )
                .and_then(|bytes| bytes.checked_add(carried_bytes))
                .ok_or(RawQuantumRefusal::Capacity)?;
                let held = self.adapter.voids.take_recovery_lease();
                let Some(reserver) = self.adapter.ledger.resource_reserver() else {
                    self.adapter.voids.return_recovery_lease(held);
                    return Err(RawQuantumRefusal::ForeignLedger);
                };
                let lease = match reserver.resize(held, bytes) {
                    Ok(lease) => lease,
                    Err((held, refusal)) => {
                        self.adapter.voids.return_recovery_lease(held);
                        return Err(RawQuantumRefusal::Resource(refusal));
                    }
                };
                let (standing, carried) = match self.adapter.voids.take_recovery() {
                    Some(aborted) => (aborted.model_retire, aborted.effects),
                    None => (None, super::super::ObjectEffects::default()),
                };
                self.adapter.drop_scoped_break();
                let upper = self.adapter.stream.consumed_through();
                let mut recovery = self.adapter.begin_stream_recovery(upper, bytes, lease);
                recovery.model_retire = standing;
                recovery.effects = carried;
                self.adapter.voids.stand_recovery(recovery);
            }
        }
        // Resume a recovery in progress (scoped or stream), or start
        // one from the pending break. Observe the pending break
        // while prepaying: a refused preflight keeps the scope for
        // retry instead of dropping it, and neither break runs
        // twice.
        let mut recovery = match self.adapter.voids.take_recovery() {
            Some(recovery) => recovery,
            None => {
                if !self.adapter.scoped_break_pending() {
                    // No void stands: spend the tick's budget on owed
                    // taint-overflow marks so they always drain, then
                    // report idle only once nothing is owed.
                    if self.adapter.has_taint_overflow_pending() {
                        if self.adapter.drain_taint_overflow_slice(budget) {
                            return Ok(RecoveryProgress::Done(false));
                        }
                        return Ok(RecoveryProgress::Yielded);
                    }
                    return Ok(RecoveryProgress::Done(false));
                }
                let bytes = super::super::joint_audit::raw_disposition_storage_bound(
                    &self.adapter,
                    &self.model,
                )
                .ok_or(RawQuantumRefusal::Capacity)?;
                let lease = self
                    .adapter
                    .ledger
                    .resource_reserver()
                    .ok_or(RawQuantumRefusal::ForeignLedger)?
                    .reserve(bytes)
                    .map_err(RawQuantumRefusal::Resource)?;
                // The lease exists: take the break the peek observed.
                let Some(break_scope) = self.adapter.take_scoped_break() else {
                    // The peek held Some single-threaded; refund rather
                    // than void without a scope if that ever changes.
                    drop(lease);
                    return Ok(RecoveryProgress::Done(false));
                };
                let upper = self.adapter.stream.consumed_through();
                self.adapter
                    .begin_scoped_recovery(break_scope, upper, bytes, lease)
            }
        };
        // Drive slices until the budget exhausts or the recovery
        // completes. A scoped void fails exactly its stuck domains;
        // the re-arm already discarded their heads, so delivery
        // replays nothing (verifying empty against empty) and closes
        // the feeds for reseed. Healthy domains are outside the
        // failure's scope and seal through it; no watermark, no
        // invalidation, no global cut. A stream recovery fails every
        // domain its fence-all phase visited instead.
        loop {
            if *budget == 0 {
                self.adapter.voids.stand_recovery(recovery);
                return Ok(RecoveryProgress::Yielded);
            }
            let (adapter, model) = self.parts();
            if adapter.recover_scoped_slice(model, &mut recovery, budget) {
                break;
            }
        }
        if recovery.stream {
            // The fence-all phase accumulated every domain in key
            // order; the failure scopes them without re-sorting.
            let failure = SealFailure {
                take_failed: None,
                scope: super::super::SealFailureScope::AffectedDomains(recovery.stream_scope),
                gap: INGEST_BREAK_VOID_GAP,
                effects: recovery.effects,
                h3_voided: None,
                fence: Some(recovery.upper),
            };
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter
                .audit
                .note_failure(self.adapter.stream.consumed_through());
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.carry_pending_void(PendingVoid {
                failure,
                bytes: recovery.bytes,
                lease: recovery
                    .lease
                    .expect("a break void carries its prepaid lease"),
            });
            return Ok(RecoveryProgress::Done(true));
        }
        let mut domains: Vec<crate::semantics_objects::ObjectDomain> = recovery
            .scope
            .domains
            .iter()
            .filter_map(|key| {
                self.adapter.domains.key_states().get(key).map(|state| {
                    crate::semantics_objects::ObjectDomain::sealed(
                        &super::super::JournalDomainProof {
                            key: *key,
                            era: state.era,
                        },
                    )
                })
            })
            .collect();
        domains.sort();
        domains.dedup();
        let failure = SealFailure {
            take_failed: None,
            scope: super::super::SealFailureScope::AffectedDomains(domains),
            gap: INGEST_BREAK_VOID_GAP,
            effects: recovery.effects,
            h3_voided: None,
            fence: Some(recovery.upper),
        };
        self.last_void_scope = Some(JointVoidScope::Scoped);
        self.carry_pending_void(PendingVoid {
            failure,
            bytes: recovery.bytes,
            lease: recovery
                .lease
                .expect("a break void carries its prepaid lease"),
        });
        Ok(RecoveryProgress::Done(true))
    }

    /// Keep a void's own failure (sessions Uncertain(OutcomeLost), views and
    /// objects retired, bootstraps voided) for the consumers of the next audit
    /// frame, which takes it in a slot of its own. Several can meet here: a
    /// watchdog break, then a lost call read before the audit, or one that a
    /// thrown away frame brought back. The frame then tells them as one, with
    /// the highest fence and the harder of the reasons.
    pub(crate) fn carry_pending_void(&mut self, void: PendingVoid) {
        let Some(pending) = self.pending_void.as_mut() else {
            self.pending_void = Some(void);
            return;
        };
        let (kept, failure) = (&mut pending.failure, void.failure);
        kept.fence = kept.fence.max(failure.fence);
        kept.merge_scope_from(&failure);
        if crate::semantics_key_use::disposition_of(failure.gap)
            == crate::semantics_key_use::SealFailureDisposition::HistoryLoss
        {
            kept.gap = failure.gap;
        }
        let effects = &mut kept.effects.effects;
        effects.reserve_exact(failure.effects.effects.len());
        effects.extend(failure.effects.effects);
        pending.bytes = pending.bytes.saturating_add(void.bytes);
        pending.lease.absorb(void.lease);
    }

    /// Take the last void's scope, if a void ran: the Idle caller uses
    /// it to decide the follow-up disposal (scoped voids strand
    /// nothing more; stream voids strand staged calls across the wiped
    /// history). Cleared on take.
    pub(crate) fn take_last_void_scope(&mut self) -> Option<JointVoidScope> {
        self.last_void_scope.take()
    }

    /// Record a watchdog scoped break after a running quantum was
    /// abandoned: each member is (caller, domain tag, image
    /// cookie/exec, router). The next running Idle collect consumes it
    /// with a scoped void (stuck session plus seal-barring unbound
    /// staging) instead of a stream void. A stopped adapter takes
    /// nothing (the void refuses it anyway).
    pub(crate) fn break_scoped_after_running_abandon(
        &mut self,
        members: &[(u32, u64, (u64, u64), u64)],
    ) {
        if !self.adapter.stream.is_stopped() {
            self.adapter.break_scoped_for_watchdog(members);
        }
    }

    /// Take the void's failure for an audit frame's raw slot.
    pub(crate) fn take_pending_void(&mut self) -> Option<PendingVoid> {
        self.pending_void.take()
    }

    /// The void failure still awaiting its audit frame.
    #[cfg(test)]
    pub(crate) fn pending_void_for_test(&self) -> Option<&SealFailure> {
        self.pending_void.as_ref().map(|pending| &pending.failure)
    }

    /// The bytes the pending void prepaid for its failure buffers.
    #[cfg(test)]
    pub(crate) fn pending_void_bytes_for_test(&self) -> Option<usize> {
        self.pending_void.as_ref().map(|pending| pending.bytes)
    }

    /// Whether the pending void's lease charges exactly `bytes`.
    #[cfg(test)]
    pub(crate) fn pending_void_lease_is_exactly_for_test(&self, bytes: usize) -> bool {
        let Some(reserver) = self.adapter.ledger.resource_reserver() else {
            return false;
        };
        self.pending_void.as_ref().is_some_and(|pending| {
            reserver.covers(&pending.lease, bytes) && !reserver.covers(&pending.lease, bytes + 1)
        })
    }

    /// The capture's one object model, with its retained history (read
    /// side): seal delivery and projection borrow this identity.
    pub(crate) fn model(&self) -> &ObjectSemantics {
        &self.model
    }

    /// The capture's one object model (seal-tick side).
    #[cfg_attr(not(test), allow(dead_code))] // The staged seal tick owns the model's write side.
    pub(crate) fn model_mut(&mut self) -> &mut ObjectSemantics {
        &mut self.model
    }
}

impl std::fmt::Debug for JointCaptureOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JointCaptureOwner(<retained>)")
    }
}
