//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/adapter.rs

use super::*;

impl JournalAdapter {
    /// Test-only count of journal leaves visited by recovery and
    /// rejection work so far.
    #[cfg(test)]
    pub(crate) fn leaf_visits_for_test(&self) -> usize {
        self.voids.test_leaf_visits.get()
    }

    /// Test-only: count journal rows a Births-path scan examined.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn note_births_visits(&self, rows: usize) {
        self.domains
            .test_births_visits
            .set(self.domains.test_births_visits.get().saturating_add(rows));
    }

    /// Test-only Births-path journal visit meter reading.
    #[cfg(test)]
    pub(crate) fn births_visits_for_test(&self) -> usize {
        self.domains.test_births_visits.get()
    }

    /// Test-only Births-path journal visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_births_visits_for_test(&self) {
        self.domains.test_births_visits.set(0);
    }

    /// Test-only cumulative paid units through adapter recovery slices
    /// so far: every unit a void, deferred rejection or taint drain
    /// debited, harvested per slice. Journal leaves and model retire
    /// units are subsets; claim-probe deposits, doom decisions and
    /// empty-table probes make up the rest.
    #[cfg(test)]
    pub(crate) fn recovery_units_for_test(&self) -> usize {
        self.voids.test_recovery_units.get()
    }

    /// Test-only: void work outstanding on the next Idle tick. Deferred
    /// rejections always drain first (even on a terminal adapter); past
    /// them, a terminal adapter (invalidated, stopped, consumed through)
    /// reports no void, while a healthy one works while a stream break,
    /// a scoped break, a recovery, or taint-overflow marks stand. The
    /// Idle void path spends the tick's budget while this holds (or
    /// reports no void once it clears), so a budget-1 driver asserts
    /// exactly one spent unit per outstanding poll.
    #[cfg(test)]
    pub(crate) fn void_outstanding_for_test(&self) -> bool {
        if self.rejection_pending() {
            return true;
        }
        if self.stream.invalidated
            || self.stream.stopped
            || self.stream.consumed_through == u64::MAX
        {
            return false;
        }
        self.stream.stream_broken
            || self.voids.scoped_break.is_some()
            || self.voids.scoped_recovery.is_some()
            || self.has_taint_overflow_pending()
    }

    /// Test-only maximum queued claims on one staged identity. A claim
    /// probe over an identity (no image) prices exactly its queued
    /// claims, so this bounds every classify/wipe probe in a void.
    #[cfg(test)]
    pub(crate) fn max_queued_claims_for_test(&self) -> usize {
        self.claim_store
            .claims
            .values()
            .map(|claimants| claimants.values().map(VecDeque::len).sum::<usize>())
            .max()
            .unwrap_or(0)
    }

    /// Test-only count of staged open entries carrying an unbounded
    /// abandonment (the same predicate the preservation read uses).
    /// Only these rows can need a preservation basis, a doom decision
    /// or a wipe excuse probe; settled rows cost their reads alone.
    #[cfg(test)]
    pub(crate) fn unbounded_open_for_test(&self) -> usize {
        self.staged
            .open
            .values()
            .filter(|entry| {
                entry.abandon.as_ref().is_some_and(|staged| {
                    abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
                })
            })
            .count()
    }

    /// Test-only deferred-rejection backlog: queued plans plus whether a
    /// recovery cursor is active. The void drains these before its own
    /// recovery under the same budget, so a void bound samples this.
    #[cfg(test)]
    pub(crate) fn rejections_for_test(&self) -> (usize, bool) {
        (
            self.rejections.rejection_queue.len(),
            self.rejections.rejection_active.is_some(),
        )
    }

    /// Test-only pending void scope: stuck domain keys and stuck images
    /// from the active recovery, else the pending scoped break, plus
    /// whether the active recovery voids the whole stream (a stream
    /// recovery carries an empty scope and fences every key instead);
    /// `None` when no void stands. A scoped fence visits each stuck
    /// domain once.
    #[cfg(test)]
    pub(crate) fn void_scope_for_test(&self) -> Option<(usize, usize, bool)> {
        if let Some(recovery) = self.voids.scoped_recovery.as_ref() {
            return Some((
                recovery.scope.domains.len(),
                recovery.scope.images.len(),
                recovery.stream,
            ));
        }
        let scope = self.voids.scoped_break.as_ref()?;
        Some((scope.domains.len(), scope.images.len(), false))
    }

    /// Test-only harvest of one finished recovery slice's debited units
    /// into the cumulative counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn harvest_recovery_units(
        &self,
        credit: &Credit<'_>,
    ) {
        let spent = credit.spent();
        self.voids
            .test_recovery_units
            .set(self.voids.test_recovery_units.get() + spent);
    }

    /// Test-only count of terminal-input checks so far.
    #[cfg(test)]
    pub(crate) fn awaits_terminal_checks_for_test(&self) -> usize {
        self.sealing.awaits_terminal_checks.get()
    }

    /// Test-only count of staging rows examined by seal barrier checks
    /// so far (open plus refused, in scan order, short-circuiting on
    /// the first barrier when one stands).
    #[cfg(test)]
    pub(crate) fn barrier_row_visits_for_test(&self) -> usize {
        self.sealing.barrier_row_visits.get()
    }

    /// Test-only count of paid production-seal scan units so far: every
    /// row, identity and prepaid decision unit.
    #[cfg(test)]
    pub(crate) fn seal_scan_units_for_test(&self) -> usize {
        self.sealing.seal_scan_units.get()
    }

    /// Test-only upper bound on the paid units one production seal of
    /// `key`'s image can charge, from the charge model over the live
    /// tables: one unit per staged row, at most one per identity (each
    /// identity comes from a staged row), the largest prepaid decision
    /// (conversion), plus the one settlement credit. Tests derive their
    /// poll bounds from this, never from a bare constant.
    #[cfg(test)]
    pub(crate) fn seal_charge_bound_for_test(&self, image: (u64, u64)) -> usize {
        let rows = self.staged.open.len() + self.staged.refused.len();
        let keys = self.domains.image_keys.get(&image).map_or(0, Vec::len);
        seal_advance_units_bound(rows, keys)
    }

    /// Test-only count of bound keys (every image), for derived seal
    /// poll bounds.
    #[cfg(test)]
    pub(crate) fn key_count_for_test(&self) -> usize {
        self.domains.keys.len()
    }

    /// Test-only: `count` records were read.
    #[cfg(test)]
    pub(crate) fn read_records_for_test(&mut self, count: usize) {
        for _ in 0..count {
            self.stream.advance();
        }
    }

    /// Test-only: every history up to the last record read is void.
    #[cfg(test)]
    pub(crate) fn void_all_read_for_test(&mut self) {
        self.stream.void_through(self.stream.consumed_through());
    }

    /// Test-only: begin a key history of one process, as its attested birth
    /// does.
    #[cfg(test)]
    pub(crate) fn begin_history_for_test(&mut self, image: (u64, u64)) {
        assert!(self.domains.insert_key(JournalDomainKey {
            domain_tag: 1,
            caller: 1,
            cookie: image.0,
            exec: image.1,
            router: 1,
            incarnation: 0,
        }));
    }

    /// Test-only: the processes whose histories the next frame ends.
    #[cfg(test)]
    pub(crate) fn ending_histories_for_test(&self) -> Vec<u64> {
        self.voids.lost_calls_for_test().iter().copied().collect()
    }

    /// Test-only count of rows decided seals' applications visited after
    /// their prepay so far.
    #[cfg(test)]
    pub(crate) fn seal_apply_visits_for_test(&self) -> usize {
        self.sealing.seal_apply_visits.get()
    }

    /// Test-only: stage `rows` synthetic unconverted open entries cloned
    /// from a retained one onto an unkeyed foreign image, above every cut
    /// (so they bar nothing), each with its census membership and custody
    /// charge, so bounded recovery work has many journal rows to visit.
    #[cfg(test)]
    pub(crate) fn populate_foreign_open_rows_for_test(&mut self, rows: usize) {
        let template = *self
            .staged
            .open
            .values()
            .next()
            .expect("a retained open entry");
        for index in 0..rows as u64 {
            let native = (u64::MAX - 1, index);
            let mut entry = template;
            entry.image = (template.image.0 ^ 0x5eed_0000, template.image.1);
            entry.begin_ordinal = u64::MAX / 2 + index;
            entry.end = None;
            entry.abandon = None;
            entry.converted_ticket = None;
            entry.converted_for = None;
            entry.end_converted = false;
            entry.raw_resource = None;
            entry.collected_origin = None;
            entry.s1only_subject = None;
            self.ledger
                .charge_h8open(entry.begin_ordinal, 1)
                .expect("synthetic custody charges");
            self.staged.retained_member_inc(
                identity_of_begin(&entry.begin),
                RetainedMember::Open(native),
            );
            assert!(self.staged.open.insert(native, entry).is_none());
        }
    }

    /// Test-only: stage foreign refused rows above every cut (clear,
    /// barring nothing), each with its census membership, so a bounded
    /// seal scan ends in its refused phase. The barrier visits opens by
    /// key then refused by index, so these rows are always the scan's
    /// tail: a final refused row spending the last credit pins the
    /// exact-fit boundary (clear at zero must yield before settlement).
    #[cfg(test)]
    pub(crate) fn populate_foreign_refused_rows_for_test(&mut self, rows: usize) {
        let template = *self
            .staged
            .open
            .values()
            .next()
            .expect("a retained open entry");
        let foreign = (
            template.image.0 ^ 0x5eed_0001,
            template.image.1 ^ 0x5eed_0001,
        );
        assert!(
            !self.domains.image_keys.contains_key(&foreign),
            "foreign refused image stays unbound"
        );
        for index in 0..rows as u64 {
            let refused = RefusedBegin {
                cut: u64::MAX / 2 + index,
                image: foreign,
                pid_tgid: 0x0100_0001,
                function: 0,
                slot: 0,
                session: 0,
                mechanism: 0,
                slot_id: 0,
                user_type: 0,
                capture: 0,
                flags: 0,
                entry_ns: u64::MAX / 2 + 10_000 + index,
                session_status: 0,
                layout: 0,
                corroborated_return: None,
            };
            self.staged.retained_refused_inc(&refused);
            self.staged.refused.edit().push(refused);
        }
    }

    /// Test-only: stage one unbound refused barrier row at the end of the
    /// refused table, of an unknown process at `frontier` so it bars every
    /// seal past it. A bounded scan must visit every clear before it;
    /// unlike a clear exact-fit, a barrier exact-fit decides at zero
    /// (a retry advances nothing, so no settlement credit is owed).
    #[cfg(test)]
    pub(crate) fn populate_unbound_refused_barrier_row_for_test(&mut self, frontier: u64) {
        let template = *self
            .staged
            .open
            .values()
            .next()
            .expect("a retained open entry");
        let foreign = (0, template.image.1 ^ 0x5eed_0002);
        assert!(
            !self.domains.image_keys.contains_key(&foreign),
            "unbound refused image stays unbound"
        );
        let refused = RefusedBegin {
            cut: frontier,
            image: foreign,
            pid_tgid: 0x0100_0002,
            function: 0,
            slot: 0,
            session: 0,
            mechanism: 0,
            slot_id: 0,
            user_type: 0,
            capture: 0,
            flags: 0,
            entry_ns: u64::MAX / 2 + 20_000,
            session_status: 0,
            layout: 0,
            corroborated_return: None,
        };
        self.staged.retained_refused_inc(&refused);
        self.staged.refused.edit().push(refused);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] whose
    /// BEGIN already has its END at `frontier`: settled unbound history
    /// the frame holds, which only a void or a refusal disposal sheds,
    /// so the seal retries instead of advancing as future input.
    #[cfg(test)]
    pub(crate) fn populate_unbound_settled_barrier_row_for_test(&mut self, frontier: u64) {
        let end = self
            .staged
            .open
            .values()
            .find_map(|entry| entry.end)
            .expect("a retained open entry with an END");
        self.populate_unbound_barrier_row_for_test(frontier);
        let mut entry = self
            .staged
            .open
            .get_mut(&(u64::MAX, 0))
            .expect("staged barrier");
        entry.end = Some(StagedEnd {
            ordinal: frontier,
            end: end.end,
        });
    }

    /// Test-only: stage one unbound barrier row at the end of the open
    /// table (native `(u64::MAX, 0)`, past every
    /// [`Self::populate_foreign_open_rows_for_test`] clear), of an unknown
    /// process at `frontier` so it bars every seal past it. A
    /// bounded scan must visit every clear before it; a cached decision
    /// must spare every same-frame retry the rescan. Its BEGIN is still
    /// in flight at the cut (no terminal), like a live caller's call
    /// whose return lands in the next quantum.
    #[cfg(test)]
    pub(crate) fn populate_unbound_barrier_row_for_test(&mut self, frontier: u64) {
        self.populate_unbound_in_flight_row_at_for_test((u64::MAX, 0), frontier);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] at an
    /// explicit native key and begin ordinal (several in-flight rows).
    #[cfg(test)]
    pub(crate) fn populate_unbound_in_flight_row_at_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) {
        let template = *self
            .staged
            .open
            .values()
            .next()
            .expect("a retained open entry");
        let mut entry = template;
        entry.image = (0, template.image.1);
        entry.begin_ordinal = ordinal;
        entry.end = None;
        entry.abandon = None;
        entry.converted_ticket = None;
        entry.converted_for = None;
        entry.end_converted = false;
        entry.raw_resource = None;
        entry.collected_origin = None;
        entry.s1only_subject = None;
        // The barrier's begin ordinal sits at the sealed frontier, which
        // real history already charges; custody needs a unique ticket, so
        // charge a synthetic one past every clear instead of colliding.
        let custody = u64::MAX / 2 + self.staged.open.len() as u64 + 1_000_000;
        self.ledger
            .charge_h8open(custody, 1)
            .expect("synthetic custody charges");
        self.staged.retained_member_inc(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        assert!(self.staged.open.insert(native, entry).is_none());
    }

    /// Test-only read of the adapter invalidation flag; see above.
    #[cfg(test)]
    pub(crate) fn invalidated_for_test(&self) -> bool {
        self.stream.invalidated
    }

    /// Test-only read of one image's preservation basis progress:
    /// (live keys collected so far, whether the basis is complete),
    /// or (0, false) when no recovery stands or the image is
    /// untouched. One-credit machine twins assert the built count
    /// grows by at most one leaf per poll.
    #[cfg(test)]
    pub(crate) fn preserve_basis_progress_for_test(&self, image: (u64, u64)) -> (usize, bool) {
        match self
            .voids
            .scoped_recovery
            .as_ref()
            .and_then(|recovery| recovery.preserve_basis.get(&image))
        {
            Some(basis) => (basis.live.len(), basis.done),
            None => (0, false),
        }
    }

    /// Whether a lost-quantum fence can resync the next collection: the
    /// post-flag mirror of the fail-closed arms in `resolve_birth_cut`. A
    /// stopped adapter never resyncs; on a linked lane a spent consumption
    /// frontier (`MAX`) leaves no frontier to fence. The running re-arm
    /// checks this before abandoning: when no resync is possible the
    /// recovery cannot land, so the machine keeps the latched stop
    /// instead of spending re-arms on it.
    pub(crate) fn lost_quantum_can_resync(&self, linked: bool) -> bool {
        !self.stream.is_stopped() && (!linked || self.stream.consumed_through() != u64::MAX)
    }

    /// Stop the adapter (tests: the stopped twin poses the lane the
    /// re-arm pre-check refuses).
    #[cfg(test)]
    pub(crate) fn stop_for_test(&mut self) {
        self.stream.stopped = true;
    }

    /// Read-only allocation identity check; this never binds a new producer.
    pub(crate) fn retains_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.session
            .producers()
            .is_some_and(|held| held.same_producers(producers))
    }

    #[cfg(test)]
    pub(crate) fn image_tainted_for_test(&self, image: (u64, u64)) -> bool {
        self.is_tainted(image)
    }

    #[cfg(test)]
    pub(crate) fn image_sighted_for_test(&self, image: (u64, u64)) -> bool {
        self.domains.sightings.contains_key(&image)
    }

    /// Tests-only disagreement: replace one open original's collected
    /// origin so predicates that require it to equal the admission's
    /// origin can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_collected_origin_for_test(
        &mut self,
        native: JournalNativeKey,
        origin: Option<joint_driver::CollectedCallOrigin>,
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.collected_origin = origin;
        true
    }

    /// Tests-only disagreement: change one open original's function so
    /// the entry-versus-admission function checks can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_open_function_for_test(
        &mut self,
        native: JournalNativeKey,
        function: u32,
    ) -> bool {
        let Some(mut entry) = self.staged.open.get_mut(&native) else {
            return false;
        };
        entry.function = function;
        true
    }
}
