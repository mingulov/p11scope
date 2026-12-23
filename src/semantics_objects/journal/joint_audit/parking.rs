//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    /// Whether an original failure's exact (filled) scope names this
    /// target, without a still-filling original's all-key bound.
    pub(super) fn exactly_affects(&self, target: &JointFeedTarget) -> bool {
        let domain = target.bootstrap().domain();
        self.original_failures()
            .any(|failure| failure.affects_domain(domain))
    }

    /// Once every original has filled, settle each provisional consumer
    /// against the exact scope exactly as binding would have: one the
    /// filled failures name stays Pending for its negative; a disjoint
    /// S1-only history becomes negative-only; a disjoint Joint history on
    /// an ingested frame stays positive and must hold its current binding
    /// (the check the provisional bound waived; a disposed frame never
    /// needs positive authority). Nothing read or delivered a consumer
    /// while the fills ran.
    ///
    /// One pass: the filled scopes are gathered once into an ordered set,
    /// so each consumer costs one membership lookup. Each consumer settles
    /// on its own, so a binding refusal leaves the rest provisional for
    /// the retry.
    pub(super) fn reconcile_provisional(
        &mut self,
        ports: &JointPublicationPorts<'_>,
    ) -> Result<(), RawQuantumRefusal> {
        if !self.provisional || self.audit_fill.is_some() || self.raw_fill.is_some() {
            return Ok(());
        }
        let mut exact = BTreeSet::new();
        for failure in self.original_failures() {
            match &failure.scope {
                super::super::SealFailureScope::Unqualified => {}
                super::super::SealFailureScope::Domain(domain) => {
                    exact.insert(*domain);
                }
                super::super::SealFailureScope::AffectedDomains(domains) => {
                    exact.extend(domains.iter().copied());
                }
            }
        }
        let disposed = matches!(self.ingress, FrameIngress::Disposed(_));
        let (_, _, bindings, _) = ports.read();
        for index in 0..self.consumers.len() {
            if !self.consumers[index].provisional {
                continue;
            }
            #[cfg(test)]
            RECONCILE_PROBES.with(|probes| probes.set(probes.get() + 1));
            let consumer = &self.consumers[index];
            if !exact.contains(&consumer.target.bootstrap().domain()) {
                if consumer.mode == FeedMode::Joint {
                    if !disposed {
                        check_positive_binding(bindings, &consumer.target)?;
                    }
                } else if consumer.state == ConsumerState::Pending {
                    self.consumers[index].state = ConsumerState::NegativeOnly;
                    self.pending -= 1;
                }
            }
            self.consumers[index].provisional = false;
        }
        self.provisional = false;
        self.cursor = self
            .consumers
            .iter()
            .position(|consumer| consumer.state == ConsumerState::Pending)
            .unwrap_or(self.consumers.len());
        Ok(())
    }

    /// Reconcile membership lookups this thread made (one per
    /// provisional consumer, independent of the filled scope's width).
    #[cfg(test)]
    pub(crate) fn reconcile_probes_for_test() -> usize {
        RECONCILE_PROBES.with(std::cell::Cell::get)
    }

    pub(super) fn advance_consumer(&mut self, state: ConsumerState) {
        debug_assert!(self.consumers[self.cursor].state == ConsumerState::Pending);
        self.consumers[self.cursor].state = state;
        // Advancing is progress: the stuck streak, park flag and last
        // gap reset with the state move.
        self.consumers[self.cursor].stuck_streak = 0;
        self.consumers[self.cursor].parked = false;
        self.consumers[self.cursor].last_stuck_gap = None;
        self.pending -= 1;
        self.future += usize::from(state == ConsumerState::Future);
        self.skip_completed_consumers();
        self.reset_park();
    }

    pub(super) fn skip_completed_consumers(&mut self) {
        while self.cursor < self.consumers.len()
            && self.consumers[self.cursor].state != ConsumerState::Pending
        {
            self.cursor += 1;
        }
    }

    /// The process of the current consumer could not be read in time. That
    /// says nothing about it, so it is read again, after the others: it
    /// moves behind them. At the bound it is parked, and its next delivery
    /// ends its key history with a named, counted loss.
    pub(super) fn postpone_cut_take(&mut self) {
        let consumer = &mut self.consumers[self.cursor];
        consumer.cut_takes = consumer.cut_takes.saturating_add(1);
        consumer.parked |= consumer.cut_takes >= MAX_CUT_TAKES;
        self.consumers[self.cursor..].rotate_left(1);
        self.skip_completed_consumers();
        self.reset_park();
    }

    /// Reset sliced park cursors: frame progress moved consumers, so
    /// any parked run in progress restarts fresh next watchdog fire
    /// instead of resuming past newly stuck consumers.
    pub(super) fn reset_park(&mut self) {
        self.park_cursor = 0;
        self.parked_total = 0;
    }

    pub(super) fn advance_pending_visit(&mut self) {
        // A charged visit is progress: reset the passed consumer's
        // stuck streak (its state stays Pending for its spans).
        if self.cursor < self.consumers.len() {
            self.consumers[self.cursor].stuck_streak = 0;
            self.consumers[self.cursor].last_stuck_gap = None;
        }
        self.cursor += 1;
        self.skip_completed_consumers();
        self.reset_park();
    }

    /// Park delivery-stuck consumers (watchdog): every Pending
    /// consumer with a stuck-delivery streak that is not already
    /// parked degrades on its next delivery (forced fallback with
    /// counted loss) instead of retrying, so the frame cursor
    /// advances past it. Future consumers keep waiting (their input
    /// may still arrive); terminal consumers are done. Scans from
    /// the stalled (seal) cursor in stride slices through the budget
    /// with a resumable park cursor; yields when the budget
    /// exhausts. On completion returns the newly parked total; zero
    /// means no consumer can progress by parking (all Future,
    /// terminal, or already parked).
    pub(crate) fn park_stuck_consumers_bounded(&mut self, budget: &mut usize) -> ParkProgress {
        if self.park_cursor == 0 && self.parked_total == 0 {
            self.park_cursor = self.cursor;
        }
        loop {
            if *budget == 0 {
                return ParkProgress::Yielded;
            }
            let allowance = super::super::SCOPED_RECOVERY_SLICE.min(*budget);
            let mut examined = 0usize;
            while self.park_cursor < self.consumers.len() && examined < allowance {
                let consumer = &mut self.consumers[self.park_cursor];
                self.park_cursor += 1;
                examined += 1;
                if consumer.state == ConsumerState::Pending
                    && consumer.stuck_streak > 0
                    && !consumer.parked
                {
                    consumer.parked = true;
                    self.parked_total += 1;
                }
            }
            *budget = budget.saturating_sub(examined);
            if self.park_cursor >= self.consumers.len() {
                let total = self.parked_total;
                self.reset_park();
                return ParkProgress::Done(total);
            }
        }
    }

    pub(super) fn progress(&self) -> QuantumSealProgress {
        if self.active.is_some() {
            return QuantumSealProgress::DeliveryReady;
        }
        if self.pending != 0 {
            return QuantumSealProgress::LocalPending;
        }
        if self.future != 0 {
            QuantumSealProgress::AwaitFutureInput
        } else {
            QuantumSealProgress::Complete
        }
    }

    pub(super) fn failure_for(&self, domain: ObjectDomain) -> Option<AuditedFailure<'_>> {
        AuditedFailure::new(
            [
                self.void_failure.as_ref(),
                self.raw_failure.as_ref(),
                self.failure
                    .as_ref()
                    .or_else(|| self.active.as_ref()?.outcome.as_ref().err()),
            ],
            &self.audit,
            &self.provenance,
            self.frontier,
            domain,
        )
    }
}
