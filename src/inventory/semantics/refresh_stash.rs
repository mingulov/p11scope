//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

/// Bound on refresh receipts stashed ahead of the next tick: one tick
/// quantum's worth of quiet no-call registrations.
pub(crate) const MAX_STASHED_REFRESH_RECEIPTS: usize = crate::discovery::instances::MAX_PENDING;

/// Bounded lane stash for refresh evidence: a no-call refresh proves
/// a current partition for a quiet provider, and that proof must reach
/// a batch (the next tick merges it) instead of dropping. The refresh's
/// accompanying outcomes (invalidations from superseded proof) stash
/// beside the receipts, never discarded. Beyond
/// [`MAX_STASHED_REFRESH_RECEIPTS`] the oldest of each shed (counted);
/// a later scan re-mints superseded proof. A disclosing refresh parks
/// its disclosure quadrant beside the receipts for the same merge.
#[derive(Debug, Default)]
pub(crate) struct RefreshReceiptStash {
    pub(super) stashed: std::collections::VecDeque<CurrentPartitionReceipt>,
    pub(super) outcomes: std::collections::VecDeque<TickOutcome>,
    /// Stashed reload disclosures in drain order: router identities
    /// drain once, so a disclosing refresh parks its quadrant here for
    /// the next tick merge instead of dropping it. Bounded at the batch
    /// constructor's `MAX_INSTANCES`; past the cap the oldest shed
    /// (counted).
    pub(super) disclosures: std::collections::VecDeque<ReloadNotExcludedReport>,
    /// Stashed router count snapshots: capture-monotonic, so the
    /// maximum wins at merge time.
    pub(super) continued_across_global: u64,
    pub(super) joined_across_global: u64,
    /// Stashed disclosure-identity shed past the cap: carried into
    /// the next tick report's own shed, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    pub(super) disclosure_shed: u32,
    /// Stashed take-drain shed refresh interests: carried into the
    /// next tick report's own shed, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    pub(super) take_refresh_shed: u32,
    /// Stashed take-drain stale refresh interests: carried into the
    /// next tick report's own stale count, never a refused endpoint.
    /// Saturating u32, matching the carried-shed vocabulary.
    pub(super) take_refresh_stale: u32,
    /// Birth-bearing receipts shed past the cap. The stop line
    /// reads it, so shed offers are named, never silent.
    pub(super) birth_shed: u64,
    pub(super) shed: u64,
    /// Minimum shed outcome position: stash overflow drops positioned
    /// history, so the next merge carries it as a loss barrier. Taken
    /// on handoff; each shed reports exactly once.
    pub(super) shed_floor: Option<u64>,
}

/// A live lane's original pending custody, borrowed for one read-only
/// disposition check. Construction is private; no scalar floor or supplied
/// record collection can create this continuation authority.
pub(crate) struct PendingH3Continuation<'a> {
    pub(super) capture: &'a SemanticCapture,
    pub(super) stash: &'a RefreshReceiptStash,
    pub(super) producers: &'a crate::attach::SessionDrainProducers,
}

impl PendingH3Continuation<'_> {
    pub(crate) fn matches(
        &self,
        producers: &crate::attach::SessionDrainProducers,
        allocated_below: u64,
        pending_floor: u64,
        fault: u64,
    ) -> bool {
        self.producers.same_producers(producers)
            && self.capture.router().domain() == producers.native_domain()
            && self.stash.shed_floor.is_none()
            && self
                .capture
                .pending_h3_watermark()
                .is_some_and(|(below, awaiting, epoch)| {
                    below == allocated_below
                        && epoch == fault
                        && awaiting
                            .into_iter()
                            .chain(self.stash.min_outcome_position())
                            .min()
                            == Some(pending_floor)
                })
    }

    /// Calls only: a stashed invalidation is not an original. If the
    /// unpublished floor ever becomes decisive while it is an
    /// invalidation, the continuation cannot clear it; the resulting
    /// wedge is bounded by the no-progress guard (about 6 s).
    pub(crate) fn originals(
        &self,
    ) -> impl Iterator<Item = crate::semantic_capture::PendingH3Original<'_>> {
        self.capture
            .pending_h3_originals()
            .chain(self.stash.outcomes.iter().filter_map(|outcome| {
                let TickOutcome::Call(call) = outcome else {
                    return None;
                };
                Some((
                    call.position(),
                    call.collected_origin(),
                    call.record(),
                    call.joint_resource(),
                ))
            }))
    }
}

impl RefreshReceiptStash {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Stash one refresh's receipts and outcomes in order. Returns items
    /// shed past the cap: the caller discloses the count as refused
    /// endpoints. Outcome overflow sheds positives first: an
    /// invalidation is H2's loss boundary (a shed boundary is silent
    /// semantic loss), while a shed call is disclosed through the
    /// refusal count. Positions increase monotonically, so the oldest
    /// outcome still carries the minimum barrier when only
    /// invalidations remain.
    pub(crate) fn push_all(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) -> u64 {
        let mut shed = 0;
        self.stashed.extend(receipts);
        while self.stashed.len() > MAX_STASHED_REFRESH_RECEIPTS {
            let dropped = self.stashed.pop_front();
            if dropped.is_some_and(|receipt| receipt.birth_quantum().is_some()) {
                self.birth_shed = self.birth_shed.saturating_add(1);
            }
            shed += 1;
        }
        self.outcomes.extend(outcomes);
        while self.outcomes.len() > MAX_STASHED_REFRESH_RECEIPTS {
            let dropped = if let Some(at) = self
                .outcomes
                .iter()
                .position(|outcome| !outcome.is_invalidation())
            {
                self.outcomes.remove(at)
            } else {
                self.outcomes.pop_front()
            };
            if let Some(outcome) = dropped
                && let Some(position) = outcome.position()
            {
                self.shed_floor = Some(self.shed_floor.map_or(position, |at| at.min(position)));
            }
            shed += 1;
        }
        self.shed = self.shed.saturating_add(shed);
        shed
    }

    /// Take the stash's shed floor for one merge handoff, resetting it.
    pub(crate) fn take_shed_floor(&mut self) -> Option<u64> {
        self.shed_floor.take()
    }

    /// Minimum stashed outcome position without consuming: undisposed
    /// history awaiting the next merge. An empty stash constrains
    /// nothing; an unpositioned outcome floors at zero.
    pub(crate) fn min_outcome_position(&self) -> Option<u64> {
        if self.outcomes.is_empty() {
            return None;
        }
        Some(
            self.outcomes
                .iter()
                .map(|outcome| outcome.position().unwrap_or(0))
                .min()
                .unwrap_or(0),
        )
    }

    /// Whether the stash holds nothing to merge. A carried
    /// disclosure shed is evidence too: a shed-only stash must still
    /// merge, so its count reaches the ledger instead of stranding.
    pub(crate) fn is_empty(&self) -> bool {
        self.stashed.is_empty()
            && self.outcomes.is_empty()
            && self.disclosures.is_empty()
            && self.continued_across_global == 0
            && self.joined_across_global == 0
            && self.disclosure_shed == 0
    }

    /// Tests-only shed count: production discloses `push_all`'s return
    /// as refused endpoints instead.
    #[cfg(test)]
    pub(crate) fn shed(&self) -> u64 {
        self.shed
    }

    /// Tests-only carried disclosure-identity shed: production
    /// carries it into the next tick report instead.
    #[cfg(test)]
    pub(crate) fn disclosure_shed(&self) -> u32 {
        self.disclosure_shed
    }

    /// Tests-only stash birth shed: production reads it on the
    /// stop line instead.
    #[cfg(test)]
    pub(crate) fn birth_shed_for_test(&self) -> u64 {
        self.birth_shed
    }

    /// Drain the stashed receipts in order into the next tick batch.
    pub(crate) fn take(&mut self) -> Vec<CurrentPartitionReceipt> {
        std::mem::take(&mut self.stashed).into_iter().collect()
    }

    /// Drain the stashed outcomes in order into the next tick batch.
    pub(crate) fn take_outcomes(&mut self) -> Vec<TickOutcome> {
        std::mem::take(&mut self.outcomes).into_iter().collect()
    }

    /// Stash one refresh's disclosure quadrant beside its receipts:
    /// disclosures append in drain order while the count snapshots
    /// max-merge (router counters are capture-monotonic, so totals
    /// survive even when identities shed). Past `MAX_INSTANCES` the
    /// oldest identities shed, counted on the carried disclosure
    /// shed (never refused endpoints); the merge carries that count
    /// into the next tick report. Returns this call's shed.
    pub(crate) fn push_disclosures(
        &mut self,
        disclosures: Vec<ReloadNotExcludedReport>,
        continued_across_global: u64,
        joined_across_global: u64,
    ) -> u32 {
        const MAX: usize = crate::discovery::instances::MAX_INSTANCES;
        self.continued_across_global = self.continued_across_global.max(continued_across_global);
        self.joined_across_global = self.joined_across_global.max(joined_across_global);
        let mut shed = 0u32;
        self.disclosures.extend(disclosures);
        while self.disclosures.len() > MAX {
            self.disclosures.pop_front();
            shed = shed.saturating_add(1);
        }
        self.disclosure_shed = self.disclosure_shed.saturating_add(shed);
        shed
    }

    /// Drain the stashed disclosures in order plus the merged count
    /// snapshots and the carried disclosure shed into the next tick
    /// batch, resetting the snapshots and the shed.
    pub(crate) fn take_disclosures(
        &mut self,
    ) -> (Vec<ReloadNotExcludedReport>, u64, u64, u32, u32, u32) {
        (
            std::mem::take(&mut self.disclosures).into_iter().collect(),
            std::mem::take(&mut self.continued_across_global),
            std::mem::take(&mut self.joined_across_global),
            std::mem::take(&mut self.disclosure_shed),
            std::mem::take(&mut self.take_refresh_shed),
            std::mem::take(&mut self.take_refresh_stale),
        )
    }

    pub(crate) fn take_for_admission(
        &mut self,
        pin: &Arc<PidPin>,
        slot: u32,
    ) -> Option<CurrentPartitionReceipt> {
        let at = self.stashed.iter().rposition(|receipt| {
            Arc::ptr_eq(receipt.original_pin(), pin) && receipt.attachment_slot() == slot
        })?;
        self.stashed.remove(at)
    }
}

/// Stash one refresh report's receipts, outcomes and disclosure
/// quadrant for the next tick batch, returning the binding-hint images
/// and the receipt/outcome shed count (the refused-endpoints share).
/// Disclosure-identity shed counts on the stash's carried disclosure
/// shed instead, never in this total. Shared by the live refresh
/// path; tests drive it with real H0 reports.
pub(crate) fn stash_refresh_report(
    stash: &mut RefreshReceiptStash,
    report: &mut TickReport,
) -> (Vec<ImageIdentity>, u64) {
    let images = report
        .current()
        .iter()
        .map(|receipt| receipt.image())
        .collect();
    let shed = stash.push_all(report.take_current(), report.take_outcomes());
    let disclosures = std::mem::take(&mut report.reload_not_excluded);
    let continued = std::mem::take(&mut report.continued_across_global);
    let joined = std::mem::take(&mut report.joined_across_global);
    // The disclosure shed is already counted on the stash's carried
    // counter by the push; it rides the next merge, not this total.
    let _ = stash.push_disclosures(disclosures, continued, joined);
    // A stashed report never carries shed today (H0 refresh reports
    // are fresh), but taking it keeps a future carrier honest: shed
    // joins the stash instead of dropping with the report.
    stash.disclosure_shed = stash
        .disclosure_shed
        .saturating_add(std::mem::take(&mut report.reload_shed));
    // The take-drain shed rides beside the disclosure shed: a
    // stashed report's shed joins the stash instead of dropping
    // with the report.
    stash.take_refresh_shed = stash
        .take_refresh_shed
        .saturating_add(std::mem::take(&mut report.take_refresh_shed));
    // The take-drain stale count rides beside the shed count.
    stash.take_refresh_stale = stash
        .take_refresh_stale
        .saturating_add(std::mem::take(&mut report.take_refresh_stale));
    (images, shed)
}

/// One collected H0 tick plus the lane-stash merge behind its
/// report: the single sequencing the live collected path and the
/// held machine I/O share, so the merge cannot be dropped on one
/// path while the other's tests stay green. Returns the report and
/// the merge shed count (the refused-endpoints share; the stashed
/// outcomes themselves join the report even when nothing sheds).
pub(crate) fn tick_collected_with_stash_merge(
    capture: &mut SemanticCapture,
    stash: &mut RefreshReceiptStash,
    tick: impl FnOnce(&mut SemanticCapture) -> anyhow::Result<TickReport>,
) -> anyhow::Result<(TickReport, u64)> {
    let mut report = tick(capture)?;
    let shed = merge_stash_into_report(stash, &mut report);
    Ok((report, shed))
}

/// Merge the lane's stashed refresh evidence behind a tick report's
/// own, returning the receipt/outcome merge shed count (the
/// refused-endpoints share). The stashed and merged disclosure
/// shed joins the report's carried disclosure shed instead, never
/// this total. Shared by regular ticks and terminal quanta so quiet
/// proofs register on every path.
pub(crate) fn merge_stash_into_report(
    stash: &mut RefreshReceiptStash,
    report: &mut TickReport,
) -> u64 {
    let shed = report.merge_stashed_current(stash.take());
    let shed = shed.saturating_add(report.merge_stashed_outcomes(stash.take_outcomes()));
    let (disclosures, continued, joined, stashed_shed, stashed_take_shed, stashed_take_stale) =
        stash.take_disclosures();
    let merged_shed = report.merge_stashed_disclosures(disclosures, continued, joined);
    report.reload_shed = report
        .reload_shed
        .saturating_add(stashed_shed)
        .saturating_add(merged_shed);
    report.take_refresh_shed = report.take_refresh_shed.saturating_add(stashed_take_shed);
    report.take_refresh_stale = report.take_refresh_stale.saturating_add(stashed_take_stale);
    report.absorb_shed_floor(stash.take_shed_floor());
    shed
}

/// The custody Arc H0 actually retained for a refresh report: the
/// minted receipt's pin (adopted across a failed-bind retry), else the
/// passed pin when the refresh minted nothing. Shared by the live
/// refresh path and the retry test so both derive it identically.
pub(crate) fn effective_refresh_custody(report: &TickReport, pin: Arc<PidPin>) -> Arc<PidPin> {
    report
        .current()
        .first()
        .map(|receipt| receipt.original_pin().clone())
        .unwrap_or(pin)
}
