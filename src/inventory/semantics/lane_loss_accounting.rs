//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    /// Arm one admitted birth mint for (image, file) on the live
    /// capture's router: the key's next continued observation
    /// reports `AdmittedFirst`. Only the coordinator's admission
    /// path calls this, after a current admission stages. A shell
    /// lane stages without a capture and marks nothing.
    pub(crate) fn mark_admitted_for(&mut self, image: ImageIdentity, file: u32) {
        if let Some(live) = self.live.as_mut() {
            live.capture.mark_admitted_for(image, file);
        }
    }

    /// Log the images whose reseed re-arm the Births tail opened this
    /// step (tests only; a shell lane logs them too, re-arming
    /// nothing).
    #[cfg(test)]
    pub(crate) fn note_reseed_rearms_for_test(&mut self, images: &[ImageIdentity]) {
        self.reseed_rearm_calls.extend_from_slice(images);
    }

    /// Tests-only reseed wiring log: every image the Joint machine
    /// sent for reseed re-arm, in order. The machine twin asserts the
    /// drain wiring through this.
    #[cfg(test)]
    pub(crate) fn reseed_rearm_calls_for_test(&self) -> &[ImageIdentity] {
        &self.reseed_rearm_calls
    }

    /// Count coordinator admissions that found no binding for their
    /// image. A shell lane stages without a capture and notes
    /// nothing.
    pub(crate) fn note_admission_binding_misses_for(&mut self, misses: u64) {
        if let Some(live) = self.live.as_mut() {
            live.capture.note_admission_binding_misses_for(misses);
        }
    }

    /// Admitted-mint telemetry for the stop disclosure: (reported,
    /// attached). Zeros without a live lane. Counts only.
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        self.live
            .as_ref()
            .map_or((0, 0), |live| live.capture.admitted_mint_counts())
    }

    /// Diagnostic-only mark funnel for the stop disclosure:
    /// (attempts, duplicate refusals, cap refusals, binding
    /// misses). Zeros without a live lane. Counts only.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        self.live.as_ref().map_or((0, 0, 0, 0), |live| {
            live.capture.admitted_mark_funnel_counts()
        })
    }

    /// Retained takes that succeeded across same-instance drift
    /// (diagnostic only; zero without a live lane).
    pub(crate) fn take_drift_tolerated(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.capture.take_drift_tolerated())
    }

    /// Take-refresh cadence telemetry: keys re-scanned, yields,
    /// consumed interests, deferred health moves and discarded stale
    /// progress (diagnostic only; zero without a live lane).
    pub(crate) fn take_refresh_counts(&self) -> crate::semantic_capture::TakeRefreshCounts {
        self.live
            .as_ref()
            .map_or_else(Default::default, |live| live.capture.take_refresh_counts())
    }

    /// Machine cadence: re-observe one take-raced key while a
    /// seal retry stalls, so the next attempt validates against
    /// current truth. The step report stashes for the next tick
    /// merge (receipts, outcomes and disclosures ride the batch);
    /// scan refusals count beside the tick's. True when a step
    /// ran. Debit before work: an exhausted credit or a past
    /// service deadline preserves every interest with zero new
    /// I/O. No queued interests means no raced take, and the
    /// service stays a pure no-op without spending.
    pub(crate) fn service_take_refresh_sweep(
        &mut self,
        budget: &mut usize,
        service_deadline: Instant,
    ) -> bool {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            return test.service_take_refresh_sweep(budget, service_deadline);
        }
        if *budget == 0 || Instant::now() >= service_deadline {
            return false;
        }
        let Some(live) = self.live.as_deref_mut() else {
            return false;
        };
        if !live.capture.has_queued_take_refresh() {
            return false;
        }
        let mut report =
            live.capture
                .sweep_take_refresh(&mut live.session, budget, service_deadline);
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        let (_, shed) = stash_refresh_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        true
    }

    /// Diagnostic-only birth-funnel formation for the stop
    /// disclosure (counts only): sighting receipts minted carrying
    /// a birth, and cooldown-withheld births. Zeros without a live
    /// lane. Counts only.
    pub(crate) fn birth_offer_counts(&self) -> (u64, u64) {
        self.live
            .as_ref()
            .map_or((0, 0), |live| live.capture.birth_offer_counts())
    }

    /// Diagnostic-only birth-funnel lane drops for the stop
    /// disclosure (counts only): birth-bearing receipts in dropped
    /// oversized reports. Zero without a live lane. Counts only.
    pub(crate) fn oversized_birth_shed(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.oversized_birth_shed)
    }

    /// Diagnostic-only birth-funnel stash drops for the stop
    /// disclosure (counts only): birth-bearing refresh receipts shed
    /// past the stash cap. Zero without a live lane. Counts only.
    pub(crate) fn stashed_birth_shed(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.stashed_refresh.birth_shed)
    }

    /// Diagnostic-only birth-funnel machine drops for the stop
    /// disclosure (counts only): birth-bearing receipts in
    /// merge-refused collected batches. Zero without a live Joint
    /// machine. Counts only.
    pub(crate) fn merge_refused_births(&self) -> u64 {
        self.live.as_ref().map_or(0, |live| {
            live.joint_machine
                .as_ref()
                .map_or(0, |machine| machine.birth_merge_refused())
        })
    }

    /// The live capture for birth re-offer execution, when this
    /// lane runs one (a shell lane stages without a capture and
    /// re-offers nothing).
    pub(crate) fn live_capture_mut(&mut self) -> Option<&mut SemanticCapture> {
        self.live.as_deref_mut().map(|live| &mut live.capture)
    }

    /// Take the live router's undisclosed tally of retry arms the
    /// full table refused (see `InstanceRouter::arm_birth_retry`).
    /// Zero for a shell lane. The stop disclosure and the final
    /// dispatcher drain it, so a refusal no later Births pass took
    /// still reaches the funnel and the report.
    pub(crate) fn take_retry_unarmed_at_cap(&mut self) -> u64 {
        #[cfg(test)]
        if self.test_io.is_some() {
            return std::mem::take(&mut self.scripted_retry_unarmed);
        }
        self.live_capture_mut()
            .map_or(0, |capture| capture.take_retry_unarmed_at_cap())
    }

    /// Pose refused retry arms on a substituted lane (tests only).
    #[cfg(test)]
    pub(crate) fn pose_retry_unarmed_for_test(&mut self, unarmed: u64) {
        self.scripted_retry_unarmed = self.scripted_retry_unarmed.saturating_add(unarmed);
    }

    /// Lane-stash pending floor for the finalizer's disposition: the
    /// minimum stashed (undisposed, awaiting merge) outcome position. A
    /// shell lane stashes nothing. Stash overflow sheds ride the merged
    /// report's shed floor instead (taken at merge handoff).
    pub(crate) fn stash_pending_floor(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(io) = &self.test_io {
            return io.stash_pending_floor();
        }
        self.live
            .as_ref()
            .and_then(|live| live.stashed_refresh.min_outcome_position())
    }

    /// Whether the lane owns a live Session and H0 driver (or, in
    /// tests, substituted H0 I/O).
    pub(crate) fn is_live(&self) -> bool {
        #[cfg(test)]
        if self.test_io.is_some() {
            return true;
        }
        self.live.is_some()
    }

    /// Whether the terminal sequence finished (H0 stopped).
    pub(crate) fn is_finished(&self) -> bool {
        #[cfg(test)]
        if self.test_finished {
            return true;
        }
        self.live.as_ref().is_some_and(|live| live.finished)
    }

    /// Note calls shed without a route by one finalization (the
    /// finalizer counts them beside the aggregate unrouted gap).
    pub(crate) fn note_shed_calls(&mut self, shed: u64) {
        self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(shed);
    }

    /// Note disclosed EVENTS ring loss: records the kernel refused
    /// while the ring was full. Feeds the report's event-loss
    /// account beside the stop drain's unrouted returns.
    pub(crate) fn note_events_ring_loss(&mut self, shed: u64) {
        self.events_ring_loss = self.events_ring_loss.saturating_add(shed);
    }

    /// Poll the EVENTS ring-loss kernel counter; `Some(delta)` when it
    /// rose since the last poll. The counter is cumulative, so a failed
    /// read only delays disclosure to the next successful poll: the
    /// last good value stands and nothing is invented. A failed read
    /// also latches the unknown-loss flag (a lane without any
    /// readable counter stays quiet). Tests substitute the counter
    /// through [`LaneTestIo`]. Production callers use the
    /// coordinator's merged poll-and-disclose choke point instead of
    /// calling this directly, so a polled delta is never dropped.
    pub(crate) fn poll_events_ring_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.events_ring_loss_fails() {
                self.note_events_loss_unknown();
                return None;
            }
            let total = test.events_ring_loss()?;
            return self.note_ring_loss_total(total);
        }
        let live = self.live.as_mut()?;
        match live.session.events_ring_loss() {
            Ok(total) => self.note_ring_loss_total(total),
            Err(_) => {
                self.note_events_loss_unknown();
                None
            }
        }
    }

    /// Latch unknown EVENTS loss: a counter read failed, so
    /// events_lost may undercount until a later good read restores
    /// the exact total. Latched, never cleared.
    pub(super) fn note_events_loss_unknown(&mut self) {
        self.events_loss_unknown = true;
    }

    /// Take the unknown-loss disclosure, once per lane: true the
    /// first time a latched failure is collected for its gap, false
    /// before any failure and after the gap is recorded.
    pub(crate) fn take_events_loss_unknown(&mut self) -> bool {
        if self.events_loss_unknown && !self.events_loss_unknown_reported {
            self.events_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one cumulative counter read into the lane: `Some(delta)`
    /// on a rise. The kernel counter only grows, so the last read
    /// stands as the next baseline.
    pub(super) fn note_ring_loss_total(&mut self, total: u64) -> Option<u64> {
        let delta = total.saturating_sub(self.events_ring_loss_seen);
        self.events_ring_loss_seen = total;
        (delta > 0).then_some(delta)
    }

    /// Note disclosed length-stash losses (insert failures plus
    /// stash mismatches); feeds the summary.
    pub(crate) fn note_length_stash_loss(&mut self, insert: u64, mismatch: u64) {
        self.length_stash_loss.0 = self.length_stash_loss.0.saturating_add(insert);
        self.length_stash_loss.1 = self.length_stash_loss.1.saturating_add(mismatch);
    }

    /// Poll the length-stash kernel counters; per-counter deltas on a
    /// rise. Same cumulative-counter contract as
    /// [`Self::poll_events_ring_loss`]: a failed read latches the
    /// unknown-loss flag and delays disclosure to the next good
    /// read. Tests substitute the counters through [`LaneTestIo`].
    pub(crate) fn poll_length_stash_loss(&mut self) -> (Option<u64>, Option<u64>) {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_loss_fails() {
                self.length_loss_unknown = true;
                return (None, None);
            }
            let Some((insert, mismatch)) = test.length_stash_loss() else {
                return (None, None);
            };
            return self.note_length_stash_totals(insert, mismatch);
        }
        let Some(live) = self.live.as_mut() else {
            return (None, None);
        };
        match live.session.length_stash_loss() {
            Ok((insert, mismatch)) => self.note_length_stash_totals(insert, mismatch),
            Err(_) => {
                self.length_loss_unknown = true;
                (None, None)
            }
        }
    }

    /// Poll one length-stash kernel counter; `Some(delta)` on a rise.
    /// Same cumulative-counter contract as
    /// [`Self::poll_length_stash_loss`], one native lookup: a failed
    /// read latches the shared unknown-loss flag and delays that
    /// counter's disclosure to its next good read. The machine polls
    /// insert and mismatch separately, one budgeted action each.
    pub(crate) fn poll_length_stash_insert_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_insert_loss_fails() {
                self.length_loss_unknown = true;
                return None;
            }
            let insert = test.length_stash_insert_loss()?;
            return self.note_length_insert_total(insert);
        }
        let live = self.live.as_mut()?;
        match live.session.length_stash_insert_failures() {
            Ok(insert) => self.note_length_insert_total(insert),
            Err(_) => {
                self.length_loss_unknown = true;
                None
            }
        }
    }

    /// Poll the stash-mismatch kernel counter; `Some(delta)` on a
    /// rise. Mirrors [`Self::poll_length_stash_insert_loss`] on the
    /// mismatch half of the shared baseline and unknown flag.
    pub(crate) fn poll_length_stash_mismatch_loss(&mut self) -> Option<u64> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if test.length_stash_mismatch_loss_fails() {
                self.length_loss_unknown = true;
                return None;
            }
            let mismatch = test.length_stash_mismatch_loss()?;
            return self.note_length_mismatch_total(mismatch);
        }
        let live = self.live.as_mut()?;
        match live.session.length_stash_mismatches() {
            Ok(mismatch) => self.note_length_mismatch_total(mismatch),
            Err(_) => {
                self.length_loss_unknown = true;
                None
            }
        }
    }

    /// Take the unknown-loss disclosure, once per lane (mirrors
    /// [`Self::take_events_loss_unknown`]).
    pub(crate) fn take_length_loss_unknown(&mut self) -> bool {
        if self.length_loss_unknown && !self.length_loss_unknown_reported {
            self.length_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one cumulative counter read into the lane: per-counter
    /// deltas on a rise. The kernel counters only grow, so the last
    /// read stands as the next baseline.
    pub(super) fn note_length_stash_totals(
        &mut self,
        insert: u64,
        mismatch: u64,
    ) -> (Option<u64>, Option<u64>) {
        let insert_delta = insert.saturating_sub(self.length_stash_seen.0);
        let mismatch_delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen = (insert, mismatch);
        (
            (insert_delta > 0).then_some(insert_delta),
            (mismatch_delta > 0).then_some(mismatch_delta),
        )
    }

    /// Fold one insert-counter read into the lane: `Some(delta)` on
    /// a rise. Updates only the insert half of the shared baseline;
    /// the kernel counter only grows. A rise also waits in
    /// [`Self::pending_stash_insert_delta`] for its mismatch half:
    /// normal resume and the terminal hold take it exactly once, so
    /// an interrupted slice never strands it.
    pub(super) fn note_length_insert_total(&mut self, insert: u64) -> Option<u64> {
        let delta = insert.saturating_sub(self.length_stash_seen.0);
        self.length_stash_seen.0 = insert;
        if delta > 0 {
            let pending = self
                .pending_stash_insert_delta
                .unwrap_or(0)
                .saturating_add(delta);
            self.pending_stash_insert_delta = Some(pending);
            Some(delta)
        } else {
            None
        }
    }

    /// Take the undisclosed insert-failure rise once, for disclosure
    /// beside its mismatch half. Normal resume and the terminal hold
    /// share this take: whoever discloses first gets the delta, the
    /// other sees `None`, so the rise counts exactly once.
    pub(crate) fn take_pending_stash_insert_delta(&mut self) -> Option<u64> {
        self.pending_stash_insert_delta.take()
    }

    /// Fold one mismatch-counter read into the lane: `Some(delta)`
    /// on a rise. Updates only the mismatch half of the shared
    /// baseline.
    pub(super) fn note_length_mismatch_total(&mut self, mismatch: u64) -> Option<u64> {
        let delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen.1 = mismatch;
        (delta > 0).then_some(delta)
    }

    /// Cumulative disclosed length-stash losses (insert failures,
    /// stash mismatches): the summary's length-loss account.
    pub(crate) fn length_stash_loss_disclosed(&self) -> (u64, u64) {
        self.length_stash_loss
    }

    /// Whether the most recent lane tick's collection stopped at its
    /// record quantum with more possibly waiting. The driver reads
    /// this right after a successful tick and commits promptly so
    /// the next service drains again.
    pub(crate) fn last_collection_saturated(&self) -> bool {
        self.last_collection_saturated
    }

    /// Take stashed oversized-report shed for the next finalize's
    /// disclosure gap. The stop-line count was already noted at the
    /// drop; this drains the labels once.
    pub(crate) fn take_oversized_drop_shed(&mut self) -> BTreeMap<&'static str, u64> {
        std::mem::take(&mut self.oversized_drop_shed)
    }

    /// Calls shed without a route across finalizations.
    #[cfg(test)]
    pub(crate) fn shed_calls_disclosed(&self) -> u64 {
        self.disclosed_calls_shed
    }

    /// Tests-only EVENTS watermark: sample the retained drain's current
    /// producer position once, after the last fixture call can enter the
    /// system-wide ring. Draining until the logical consumer reaches the
    /// sample proves every record committed before it (all fixture calls)
    /// was consumed, without chasing ambient records that arrive later.
    /// `None` without a live lane or drain reads as unknown.
    #[cfg(test)]
    pub(crate) fn events_drain_producer_for_test(&self) -> Option<u64> {
        let live = self.live.as_deref()?;
        live.session
            .ring_positions()
            .events
            .map(|(producer, _consumer)| producer)
    }

    /// Tests-only EVENTS drain progress: the logical consumer has reached
    /// (or passed) `target_producer` in wrapping ring order. Positions are
    /// staging-aware (the logical consumer moves only on consumption), so
    /// staged-but-undelivered records below the watermark still read
    /// unreached. `None` without a live lane or drain reads as unknown,
    /// never reached.
    #[cfg(test)]
    pub(crate) fn events_drain_reached_for_test(&self, target_producer: u64) -> Option<bool> {
        let live = self.live.as_deref()?;
        live.session
            .ring_positions()
            .events
            .map(|(_producer, consumer)| (consumer.wrapping_sub(target_producer) as i64) >= 0)
    }

    /// Cumulative disclosed EVENTS ring loss in records: the stop
    /// line's `lost` term and the report's event-loss account.
    pub(crate) fn events_ring_loss_disclosed(&self) -> u64 {
        self.events_ring_loss
    }

    /// Lifetime (collected, joined, shed, refused) call counters for
    /// the honest stop line. Joined is H0's cumulative router count;
    /// without a live lane only finalized sheds are known.
    pub(crate) fn semantic_stop_call_counts(&self) -> (u64, u64, u64, u64) {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return (
                scripted.collected_calls,
                scripted.joined_calls,
                self.disclosed_calls_shed,
                scripted.scan_refusals,
            );
        }
        let (collected, joined, refused) = self.live.as_ref().map_or((0, 0, 0), |live| {
            (
                live.collected_calls,
                live.capture.router().counters().joined,
                live.scan_refusals,
            )
        });
        (collected, joined, self.disclosed_calls_shed, refused)
    }

    /// Lifetime hook recursion misses, fault eras and instance IDs minted
    /// (zeros without a live lane), for the stop line. Counts only.
    pub(crate) fn semantic_era_counts(&self) -> (u64, u64, u64) {
        self.live.as_ref().map_or((0, 0, 0), |live| {
            (
                live.capture.hook_misses(),
                live.capture.router().counters().eras,
                live.capture.router().instances_minted() as u64,
            )
        })
    }

    /// The lane capture's latched coverage-failure cause (`None` unless
    /// coverage permanently failed): the live lane reads its capture,
    /// substituted lanes their test I/O. Naming only; the audit
    /// receipt rows read this mid-run while the capture is alive.
    /// The stop-path owner instead reads [`Self::coverage_cell`]:
    /// by stop time a take may already have destroyed the carrier.
    pub(crate) fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        #[cfg(test)]
        if let Some(io) = self.test_io.as_ref()
            && let Some(cause) = io.coverage_failure_cause()
        {
            return Some(cause);
        }
        self.live
            .as_ref()
            .and_then(|live| live.capture.coverage_failure_cause())
    }

    /// Whether the stop-path owner already named this lane's latched
    /// cause on stderr. The owner's once-gate; only the owner arms
    /// it, and only by emitting.
    pub(crate) fn coverage_cause_named(&self) -> bool {
        self.coverage_named
    }

    /// The lane shell's first-wins latched cause for the stop-path
    /// owner: whatever the capture held at the last H0 entry's
    /// close, surviving every later take, drop and reap of the
    /// capture itself. `None` unless a latch was ever synced.
    pub(crate) fn coverage_cell(&self) -> Option<CoverageFailureCause> {
        self.coverage_cell.clone()
    }

    /// Copy the capture's currently latched coverage cause into the
    /// shell cell, first-wins: a filled cell never changes, so the
    /// first latch is the one the stop names. Every H0-driving lane
    /// entry calls this at its close (success and failure alike),
    /// so the cell holds the latch from the moment it lands, long
    /// before any take, drop or reap can destroy the carrier.
    pub(super) fn sync_coverage_cell(&mut self) {
        if self.coverage_cell.is_none() {
            self.coverage_cell = self.coverage_failure_cause();
        }
    }

    /// Arm the named-gate after emitting the cause line. Only the
    /// stop-path owner calls this, only right after an emission.
    pub(crate) fn mark_coverage_cause_named(&mut self) {
        self.coverage_named = true;
    }

    /// Lifetime skip-only fault eras (zero without a live lane), for the
    /// Joint-void line. Counts only.
    pub(crate) fn semantic_skip_eras(&self) -> u64 {
        self.live
            .as_ref()
            .map_or(0, |live| live.capture.router().counters().skip_eras)
    }

    /// The retained EVENTS decoder's terminal malformed total, for the
    /// Joint-decoder line. `None` without a live lane or drain:
    /// unknown, never zero. Read-only; substituted test lanes carry
    /// no retained drain and read unknown unless posed.
    pub(crate) fn joint_decoder_malformed(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(posed) = self.scripted_decoder_malformed {
            return posed;
        }
        self.live
            .as_ref()
            .and_then(|live| live.session.events_decoder_malformed())
    }

    /// Lifetime per-reason scan-refusal counts (zeros without a live
    /// lane), index-aligned with [`SCAN_REFUSAL_LABELS`].
    pub(crate) fn scan_refusal_counts(&self) -> [u64; 12] {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return scripted.refusal_counts;
        }
        self.live
            .as_ref()
            .map_or([0; 12], |live| live.refusal_counts)
    }

    /// Lifetime settle-ledger overflow refusals (zero without a live
    /// lane), for the stop gap's "not settled" note. Counts only.
    pub(crate) fn admission_overflow_refusals(&self) -> u64 {
        #[cfg(test)]
        if let Some(scripted) = &self.scripted_stop_counts {
            return scripted.overflow_refusals;
        }
        self.live
            .as_ref()
            .map_or(0, |live| live.admission_refusals.overflow_refusals())
    }
}
