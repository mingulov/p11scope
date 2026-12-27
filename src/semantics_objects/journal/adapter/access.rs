//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/adapter.rs

use super::*;

impl JournalAdapter {
    #[cfg(test)]
    pub(crate) fn new(limits: JournalLimits) -> Self {
        Self::with_ledger(limits, StagingLedger::new())
    }

    pub(crate) fn with_ledger(limits: JournalLimits, ledger: StagingLedger) -> Self {
        Self {
            limits,
            sealing: SealProgress::new(),
            rejections: Rejections::new(),
            stream: Stream::new(),
            voids: VoidWork::new(),
            audit: AuditChain::new(),
            diagnosis: Diagnosis::new(),
            staged: Staged::new(),
            thread_order: ThreadOrder::new(),
            claim_store: ClaimStore::new(),
            domains: Domains::new(),
            taint: Taint::new(),
            ledger,
            session: SessionPins::new(),
        }
    }

    /// The shared reservation ledger (read side).
    pub(crate) fn ledger(&self) -> &StagingLedger {
        &self.ledger
    }

    /// The shared reservation ledger (charge side): H9 staging and
    /// the key-use reducer borrow it per call.
    pub(crate) fn ledger_mut(&mut self) -> &mut StagingLedger {
        &mut self.ledger
    }

    /// Remove actual retained values before refunding their physical role.
    /// The fixed ledger bounds this scan; collecting keys never allocates.
    pub(in crate::semantics_objects::journal) fn remove_open_where(
        &mut self,
        mut remove: impl FnMut(&JournalNativeKey, &OpenEntry) -> bool,
    ) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open().len());
        let mut keys = [(0, 0); MAX_UNSETTLED_STAGED];
        let mut count = 0;
        for (key, entry) in self.staged.open() {
            if remove(key, entry) {
                keys[count] = *key;
                count += 1;
            }
        }
        for key in &keys[..count] {
            let removed = self.staged.take_open(*key).expect("retained key");
            if removed.converted_ticket.is_none() {
                self.staged.retained_member_dec(
                    identity_of_begin(&removed.begin),
                    RetainedMember::Open(*key),
                );
            }
            self.ledger.release_h8open(removed.begin_ordinal);
        }
    }

    pub(in crate::semantics_objects::journal) fn bind_resource_producers(
        &mut self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.session.bind_producers(producers)
    }

    /// The current consumption frontier: the highest ordinal consumed, in
    /// any form. The only source of seal frontiers besides older held
    /// values, so a seal can never claim unconsumed history.
    /// Test-only read of the consumed ordinal: H9 scenes mirror the
    /// seal's H3 coverage claim against it. Production passes the
    /// opaque frontier through, never minting from raw cuts.
    #[cfg(test)]
    pub(crate) fn consumed_through_for_test(&self) -> u64 {
        self.stream.consumed_through()
    }

    /// Whether history through `ordinal` is voided: births naming a cut
    /// strictly below the voided ordinal refuse (`BelowVoidFence`).
    #[cfg(test)]
    pub(crate) fn voids_through_for_test(&self, ordinal: ConsumptionOrdinal) -> bool {
        self.stream.voided_through() >= ordinal.0
    }

    /// Test-only read of the exact void fence.
    #[cfg(test)]
    pub(crate) fn voided_through_for_test(&self) -> u64 {
        self.stream.voided_through()
    }

    /// Test-only route to the production image taint, for a stashed
    /// admission whose retained original a taint (not a void) removed.
    #[cfg(test)]
    pub(crate) fn taint_image_for_test(&mut self, image: (u64, u64)) {
        self.taint_image(image, TaintCause::SightingFailure);
    }

    /// Test-only read of the stream break flag: the re-sync
    /// positives pin the broken stream after the malformed quantum
    /// and its clearing on the next unlinked collect. Production
    /// resolves and clears this only through `resolve_birth_cut`.
    #[cfg(test)]
    pub(crate) fn stream_broken_for_test(&self) -> bool {
        self.stream.is_broken()
    }

    /// Break the linked stream while ingesting, as a non-contiguous cut
    /// does in `IngestedRaw` ingestion (no raw disposal, custody held).
    #[cfg(test)]
    pub(crate) fn break_stream_for_test(&mut self) {
        self.stream.break_stream();
    }

    /// The records behind the ones read so far were made after the fault
    /// moved: every key history ends here, and what is collected next begins
    /// new ones in its own time.
    pub(crate) fn break_at_fault_move(&mut self) {
        self.stream.break_stream();
        self.audit.forget_fault();
    }

    /// Record a watchdog scoped break for one stuck session: each
    /// member is (caller, domain tag, image cookie/exec, router). A
    /// pending break unions with the new members (both still need
    /// voiding); a stream break subsumes any pending scoped break at
    /// consume time. Members name bindings; the scope covers each
    /// binding's current incarnation.
    pub(crate) fn break_scoped_for_watchdog(&mut self, members: &[(u32, u64, (u64, u64), u64)]) {
        let scoped: Vec<(JournalDomainKey, (u64, u64))> = members
            .iter()
            .map(|(caller, tag, image, router)| {
                let base = JournalDomainKey {
                    domain_tag: *tag,
                    caller: *caller,
                    cookie: image.0,
                    exec: image.1,
                    router: *router,
                    incarnation: 0,
                };
                (self.binding_scoped_key(base), *image)
            })
            .collect();
        self.voids.pend_break(scoped);
    }

    /// A process lost a call: its key histories, and only those, end as soon
    /// as the records of that call are read.
    pub(crate) fn end_histories_of(&mut self, task_cookie: u64) {
        if self.has_history_of(task_cookie) {
            self.voids.note_lost_call(task_cookie);
        }
    }

    /// Whether histories still have to end at a lost call. Nothing is audited
    /// or sealed before that is done.
    pub(in crate::semantics_objects) fn lost_calls_open(&self) -> bool {
        self.voids.lost_calls_wait() || self.voids.recovering()
    }

    /// Take the pending watchdog scoped break for the Idle void, if one
    /// stands.
    pub(crate) fn take_scoped_break(&mut self) -> Option<ScopedWatchdogBreak> {
        self.voids.take_break()
    }

    /// Whether a watchdog scoped break pends: the Idle void observes
    /// this while prepaying and takes the break only once its lease
    /// exists, so a temporary pool refusal keeps the scope for retry.
    pub(crate) fn scoped_break_pending(&self) -> bool {
        self.voids.break_pending()
    }

    /// Drop a pending watchdog scoped break unconsumed: a stream void
    /// already wiped its whole scope.
    pub(crate) fn drop_scoped_break(&mut self) {
        self.voids.drop_break();
    }

    /// Test-only read of the scoped recovery progress: (phase label,
    /// wiped-open members, wiped-refused members), or None when no
    /// recovery stands.
    #[cfg(test)]
    pub(crate) fn scoped_recovery_progress_for_test(&self) -> Option<(&'static str, usize, usize)> {
        let recovery = self.voids.recovery()?;
        let phase = match recovery.phase {
            ScopedRecoveryPhase::LostKeys { .. } => "lost-keys",
            ScopedRecoveryPhase::ClassifyOpen { .. } => "classify-open",
            ScopedRecoveryPhase::ClassifyRefused { .. } => "classify-refused",
            ScopedRecoveryPhase::Preserve { .. } => "preserve",
            ScopedRecoveryPhase::PreserveTaint { .. } => "preserve-taint",
            ScopedRecoveryPhase::PreserveDoom { .. } => "preserve-doom",
            ScopedRecoveryPhase::OverflowDrain => "overflow-drain",
            ScopedRecoveryPhase::TaintDrainOpen { .. } => "taint-drain-open",
            ScopedRecoveryPhase::TaintDrainRefused { .. } => "taint-drain-refused",
            ScopedRecoveryPhase::Fence { .. } => "fence",
            ScopedRecoveryPhase::FenceAll { .. } => "fence-all",
            ScopedRecoveryPhase::WipeOpen { .. } => "wipe-open",
            ScopedRecoveryPhase::WipeRefused { .. } => "wipe-refused",
            ScopedRecoveryPhase::StopOpen { .. } => "stop-open",
            ScopedRecoveryPhase::StopRefused { .. } => "stop-refused",
            ScopedRecoveryPhase::StopKeys { .. } => "stop-keys",
            ScopedRecoveryPhase::StopClear => "stop-clear",
            ScopedRecoveryPhase::ScopeAll { .. } => "scope-all",
            ScopedRecoveryPhase::DoomOpen { .. } => "doom-open",
            ScopedRecoveryPhase::DoomRefused { .. } => "doom-refused",
            ScopedRecoveryPhase::RawKeys { .. } => "raw-keys",
            ScopedRecoveryPhase::RawOpen { .. } => "raw-open",
            ScopedRecoveryPhase::RawRefused { .. } => "raw-refused",
            ScopedRecoveryPhase::RawClaims { .. } => "raw-claims",
            ScopedRecoveryPhase::S1Subjects { .. } => "s1-subjects",
            ScopedRecoveryPhase::S1Tainted { .. } => "s1-tainted",
            ScopedRecoveryPhase::S1Refuse { .. } => "s1-refuse",
            ScopedRecoveryPhase::S1Dispose { .. } => "s1-dispose",
            ScopedRecoveryPhase::Retire => "retire",
            ScopedRecoveryPhase::Done => "done",
        };
        Some((
            phase,
            recovery.wiped_open.len(),
            recovery.wiped_refused.len(),
        ))
    }
}
