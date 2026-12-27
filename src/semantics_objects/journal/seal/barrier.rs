//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

impl JournalAdapter {
    /// Whether a staged record stands before every key history: nobody can say
    /// which process made the call, and no history can take it. A record of a
    /// known process is no part of another one's history: its call may still
    /// run, or its own history takes it later.
    pub(in crate::semantics_objects::journal) fn stands_before_all(
        &self,
        image: (u64, u64),
    ) -> bool {
        image.0 == 0 && !self.domains.image_keys().contains_key(&image)
    }

    /// Refuse a process whose call is over and decided without a history that
    /// could take its record: nobody asks for the record any more. The process
    /// may be accepted again, with a history that begins behind it, unless the
    /// abandoned call may still change something.
    pub(in crate::semantics_objects::journal) fn refuse_left_over(&mut self, image: (u64, u64)) {
        let goes_on = self.staged.open().values().any(|entry| {
            let abandoned = entry.abandon.as_ref().filter(|_| entry.image == image);
            abandoned.is_some_and(|staged| {
                let reason = staged.abandon.reason();
                abandon_disposition(reason) == Some(AbandonDisposition::UnboundedInvalidation)
                    && !Self::abandon_proves_frame_dead(reason)
            })
        });
        if !self.refuse_for_read_records(image) {
            return;
        }
        if goes_on {
            self.promote_image_taint(image);
        } else {
            self.sealing.note_left_over(image);
        }
    }

    /// The processes refused that way since the last call.
    pub(crate) fn take_left_over(&mut self) -> Vec<(u64, u64)> {
        self.sealing.take_left_over()
    }

    /// Whether a seal barrier stands: a staged record of an unknown
    /// process ([`Self::stands_before_all`]) at or below the consumed
    /// frontier. Such entries barrier every seal past them.
    /// The watchdog consults this before parking: barrier-stuck
    /// consumers trip into re-arm and scoped void (which sheds the
    /// barrier) instead of parking (which would degrade them every
    /// frame while the barrier persists).
    ///
    /// Test-only synchronous scan: production (the watchdog) uses
    /// [`Self::has_seal_barrier_bounded`] and yields.
    #[cfg(test)]
    pub(crate) fn has_seal_barrier(&self) -> bool {
        self.has_unbound_staging(self.stream.consumed_through())
    }

    /// The revisions of every seal-scan input. Equal values prove no
    /// staged row, refused begin, binding, claim, key state, taint,
    /// sighting, void fence or wipe record changed in between.
    pub(in crate::semantics_objects::journal) fn seal_input_revision(&self) -> SealInputRevision {
        SealInputRevision {
            open: self.staged.open().revision(),
            refused: self.staged.refused().revision(),
            image_keys: self.domains.image_keys().revision(),
            claims: self.claim_store.claims().revision(),
            keys: self.domains.key_states().revision(),
            tainted_images: self.taint.tainted_images().revision(),
            taint_evidence: self.taint.evidence().revision(),
            taint_overflow: self.taint.overflow().revision(),
            sightings: self.domains.sightings().revision(),
            voided_through: self.stream.voided_revision(),
            void_wiped: self.voids.wiped().revision(),
        }
    }

    /// Whether one claimant is a live key of `image`: exactly membership
    /// in [`Self::live_keys_for_image`] as an indexed lookup. Keys are
    /// never removed and the one key insertion also lists the key under
    /// its own image, so the image's key list holds exactly the keys
    /// whose (cookie, exec) is that image.
    pub(in crate::semantics_objects::journal) fn live_for_image(
        &self,
        image: (u64, u64),
        claimant: &JournalDomainKey,
    ) -> bool {
        (claimant.cookie, claimant.exec) == image && self.key_is_live(*claimant)
    }

    /// Test-only: count one paid seal-scan unit (row, identity or
    /// prepaid decision unit).
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn note_seal_scan_unit(&self) {
        self.sealing
            .seal_scan_units
            .set(self.sealing.seal_scan_units.get().saturating_add(1));
    }

    /// Test-only: count one table pass of a decided seal's application
    /// (rows it visits after its prepay), for the prepay bound.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn note_seal_apply_visits(&self, rows: usize) {
        self.sealing
            .seal_apply_visits
            .set(self.sealing.seal_apply_visits.get().saturating_add(rows));
    }

    /// One bounded barrier scan: unbound staging at or below the
    /// consumed frontier, in stride slices through the budget with a
    /// resumable cursor. Yields when the budget exhausts; resumes
    /// next tick only while its barrier inputs (open, refused, image
    /// bindings, consumed frontier) are unchanged, restarting otherwise.
    pub(crate) fn has_seal_barrier_bounded(&mut self, budget: &mut usize) -> BarrierCheck {
        let frontier = self.stream.consumed_through();
        let stamp = (
            self.staged.open().revision(),
            self.staged.refused().revision(),
            self.domains.image_keys().revision(),
            frontier,
        );
        let mut scan = self
            .sealing
            .take_barrier_scan()
            .filter(|scan| scan.stamp == stamp)
            .unwrap_or(BarrierScan {
                stamp,
                open_after: None,
                refused_index: 0,
                refused_phase: false,
            });
        loop {
            if *budget == 0 {
                self.sealing.keep_barrier_scan(scan);
                return BarrierCheck::Yielded;
            }
            let allowance = SCOPED_RECOVERY_SLICE.min(*budget);
            let mut examined = 0usize;
            if !scan.refused_phase {
                let range = match scan.open_after {
                    None => self.staged.open().range((
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                    )),
                    Some(last) => self
                        .staged
                        .open()
                        .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                };
                for (key, entry) in range {
                    if examined >= allowance {
                        break;
                    }
                    examined += 1;
                    scan.open_after = Some(*key);
                    if entry.converted_ticket.is_none()
                        && entry.begin_ordinal <= frontier
                        && self.stands_before_all(entry.image)
                    {
                        *budget = budget.saturating_sub(examined);
                        self.sealing.drop_barrier_scan();
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance {
                    scan.refused_phase = true;
                    scan.refused_index = 0;
                    continue;
                }
            } else {
                while scan.refused_index < self.staged.refused().len() && examined < allowance {
                    let refused = &self.staged.refused()[scan.refused_index];
                    scan.refused_index += 1;
                    examined += 1;
                    if refused.cut <= frontier && self.stands_before_all(refused.image) {
                        *budget = budget.saturating_sub(examined);
                        self.sealing.drop_barrier_scan();
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance || scan.refused_index >= self.staged.refused().len() {
                    self.sealing.drop_barrier_scan();
                    return BarrierCheck::Clear;
                }
            }
        }
    }

    /// The current stamp for one production seal scan.
    pub(in crate::semantics_objects::journal) fn seal_scan_stamp(
        &self,
        frontier: u64,
        key: JournalDomainKey,
        birth_cut: u64,
        mode: SealScanMode,
    ) -> SealScanStamp {
        SealScanStamp {
            inputs: self.seal_input_revision(),
            frontier,
            key,
            birth_cut,
            mode,
        }
    }

    /// One bounded production-seal scan: every staged-row predicate the
    /// seal decides on (birth coverage, barrier, attribution, terminal
    /// wait, history, loss bounds, held pin, abandonment classes,
    /// return readiness), then the per-identity claim checks, through
    /// one resumable cursor that pays one unit of `budget` per visited
    /// row or identity before reading it. A birth failure wins at once
    /// in seal mode; a barrier decides after every row (a later birth
    /// failure wins) and skips the identity phase. The scan resumes only
    /// under an identical stamp: any change to any input, the frontier,
    /// key, birth cut or mode drops every partial and completed answer
    /// and restarts. A finished scan answers retries with zero visits.
    #[allow(clippy::too_many_arguments)] // One scan carries its key's birth inputs with its frontier, slice, audit and mode.
    pub(in crate::semantics_objects::journal) fn scan_seal_inputs(
        &self,
        state: &mut SealBarrierState,
        frontier: u64,
        budget: &mut usize,
        key: JournalDomainKey,
        birth_cut: u64,
        audit: &JournalAuditReceipt,
        mode: SealScanMode,
    ) -> BarrierCheck {
        let stamp = self.seal_scan_stamp(frontier, key, birth_cut, mode);
        if state.scan.as_ref().is_some_and(|scan| scan.stamp != stamp) {
            state.scan = None;
        }
        let scan = state.scan.get_or_insert_with(|| SealScan {
            stamp,
            phase: SealScanPhase::Open { after: None },
            facts: SealScanFacts::default(),
            identities: BTreeMap::new(),
            disposable: BTreeSet::new(),
            prepaid: 0,
        });
        let image = (key.cookie, key.exec);
        loop {
            match scan.phase {
                SealScanPhase::Done => {
                    return if scan.facts.birth_mismatch {
                        BarrierCheck::BirthMismatch
                    } else if scan.facts.barrier {
                        BarrierCheck::Barrier
                    } else {
                        BarrierCheck::Clear
                    };
                }
                SealScanPhase::Open { after } => {
                    let range = match after {
                        None => self.staged.open().range((
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                        )),
                        Some(last) => self
                            .staged
                            .open()
                            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                    };
                    let mut finished = true;
                    for (native, entry) in range {
                        if *budget == 0 {
                            finished = false;
                            break;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.sealing
                                .barrier_row_visits
                                .set(self.sealing.barrier_row_visits.get().saturating_add(1));
                        }
                        scan.phase = SealScanPhase::Open {
                            after: Some(*native),
                        };
                        self.visit_seal_open(scan, image, *native, entry, audit);
                        if scan.facts.birth_mismatch {
                            // Rows past the deciding one stay unpaid:
                            // under an inherited fence they may hold
                            // more straddlers (one peek, no visit).
                            scan.facts.straddlers_unscanned =
                                self.inherited_fallback_fence(key).is_some()
                                    && (self
                                        .staged
                                        .open()
                                        .range((
                                            std::ops::Bound::Excluded(*native),
                                            std::ops::Bound::Unbounded,
                                        ))
                                        .next()
                                        .is_some()
                                        || !self.staged.refused().is_empty());
                            scan.phase = SealScanPhase::Done;
                            break;
                        }
                    }
                    if !finished {
                        return BarrierCheck::Yielded;
                    }
                    if !scan.facts.birth_mismatch {
                        scan.phase = SealScanPhase::Refused { index: 0 };
                    }
                }
                SealScanPhase::Refused { mut index } => {
                    while index < self.staged.refused().len() {
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Refused { index };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.sealing
                                .barrier_row_visits
                                .set(self.sealing.barrier_row_visits.get().saturating_add(1));
                        }
                        let refused = self.staged.refused()[index];
                        index += 1;
                        self.visit_seal_refused(scan, image, &refused);
                        if scan.facts.birth_mismatch {
                            // Kept when the deciding row itself left
                            // the count unknown.
                            scan.facts.straddlers_unscanned |=
                                self.inherited_fallback_fence(key).is_some()
                                    && index < self.staged.refused().len();
                            break;
                        }
                    }
                    scan.phase = if scan.facts.birth_mismatch || scan.facts.barrier {
                        SealScanPhase::Done
                    } else {
                        SealScanPhase::Identities { after: None }
                    };
                }
                SealScanPhase::Identities { mut after } => {
                    loop {
                        let next = match after {
                            None => scan.identities.iter().next(),
                            Some(last) => scan
                                .identities
                                .range((
                                    std::ops::Bound::Excluded(last),
                                    std::ops::Bound::Unbounded,
                                ))
                                .next(),
                        };
                        let Some((identity, slot)) =
                            next.map(|(identity, slot)| (*identity, *slot))
                        else {
                            break;
                        };
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Identities { after };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        self.note_seal_scan_unit();
                        self.visit_seal_identity(&mut scan.facts, key, &identity, &slot, audit);
                        after = Some(identity);
                    }
                    scan.phase = SealScanPhase::Done;
                }
            }
        }
    }

    /// Bounded terminal-wait check for a disposed frame's selected
    /// target: the same paid scan as a seal (no birth check), resuming
    /// from `state` under an identical stamp. `None` when the budget
    /// exhausted mid-scan; a finished scan answers retries with zero
    /// visits.
    pub(in crate::semantics_objects) fn awaits_future_terminal_bounded(
        &self,
        state: &mut SealBarrierState,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        audit: &JournalAuditReceipt,
        budget: &mut usize,
    ) -> Option<bool> {
        match self.scan_seal_inputs(
            state,
            frontier.0,
            budget,
            bootstrap.proof().key,
            bootstrap.birth_cut(),
            audit,
            SealScanMode::AwaitsOnly,
        ) {
            BarrierCheck::Yielded => None,
            _ => Some(
                state
                    .scan
                    .as_ref()
                    .is_some_and(|scan| scan.facts.awaits_terminal()),
            ),
        }
    }
}
