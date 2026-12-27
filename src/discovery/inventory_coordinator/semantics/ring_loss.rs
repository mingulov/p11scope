//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// A loss gap of the lane belongs to no caller, module or process. The
    /// texts are fixed, so repeat rises coalesce onto one row.
    fn record_lane_loss_gap(&mut self, subject: &str, reason: &str) {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: subject.into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
    }

    /// Disclose an EVENTS ring-loss rise: exact counts on the stop
    /// line's `lost` term and the report's event-loss account, plus
    /// one named gap. Ring loss is never folded into shed, so the
    /// stop line keeps collected == joined + shed. The reason stays
    /// stable so repeat rises coalesce onto one gap row; the exact
    /// cumulative count lives in events_lost.
    fn disclose_events_ring_loss(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        delta: u64,
    ) {
        lane.note_events_ring_loss(delta);
        self.record_lane_loss_gap(
            "native capture events lost",
            "the EVENTS ring was full; the kernel refused records \
                 before the drain could read them \
                 (kernel reserve failures; exact count in events_lost)",
        );
    }

    /// Poll the EVENTS ring-loss counter and disclose the outcome:
    /// a rise stages the named loss gap with exact counts; the
    /// first failed read stages one "loss unknown" gap. The single
    /// choke point for every commit, publish, hold and stop path,
    /// so a caller cannot poll a delta and drop it.
    pub(crate) fn poll_and_disclose_events_ring_loss(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) {
        if let Some(delta) = lane.poll_events_ring_loss() {
            self.disclose_events_ring_loss(lane, delta);
        }
        if lane.take_events_loss_unknown() {
            self.record_lane_loss_gap(
            "native capture events loss unknown",
            "the EVENTS ring-loss counter could not be read; events_lost may undercount until a later good read restores the exact cumulative total",
        );
        }
    }

    /// Disclose a length-stash loss rise: exact counts feed the
    /// summary, plus one named gap. Insert failures mean the stash
    /// map was full (calls ran without retention); mismatches mean
    /// a stale row was deleted, never trusted. The reason stays
    /// stable so repeat rises coalesce onto one gap row; the exact
    /// cumulative counts live in the summary.
    fn disclose_length_stash_loss(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        insert: u64,
        mismatch: u64,
    ) {
        lane.note_length_stash_loss(insert, mismatch);
        self.record_lane_loss_gap(
            "key sizes lost some lengths",
            "the length stash dropped retention (a full map or a \
                 stale row; exact counts in the semantic capture summary)",
        );
    }

    /// Poll the length-stash counters and disclose the outcome
    /// beside the ring loss: a rise stages the named loss gap with
    /// exact counts; the first failed read stages one "loss
    /// unknown" gap. Without `--key-sizes` the counters stay zero,
    /// so the lane stays quiet. An undisclosed split insert rise
    /// waiting in the lane joins the tuple read here, so a terminal
    /// hold after an interrupted slice keeps it.
    pub(crate) fn poll_and_disclose_length_stash_loss(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) {
        let pending = lane.take_pending_stash_insert_delta();
        let (insert, mismatch) = lane.poll_length_stash_loss();
        let insert = match (pending, insert) {
            (None, None) => None,
            (pending, insert) => Some(pending.unwrap_or(0).saturating_add(insert.unwrap_or(0))),
        };
        self.disclose_retained_length_stash_loss(lane, insert, mismatch);
    }

    /// Disclose retained stash deltas polled one native lookup at a
    /// time: a rise stages the named loss gap with exact counts; the
    /// first failed read stages one "loss unknown" gap. The machine
    /// retains the insert delta across slices and discloses both
    /// together once the mismatch lookup lands, so one publication
    /// stages at most one named gap plus one unknown gap.
    pub(crate) fn disclose_retained_length_stash_loss(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        insert: Option<u64>,
        mismatch: Option<u64>,
    ) {
        if insert.is_some() || mismatch.is_some() {
            self.disclose_length_stash_loss(lane, insert.unwrap_or(0), mismatch.unwrap_or(0));
        }
        if lane.take_length_loss_unknown() {
            self.record_lane_loss_gap(
            "key sizes loss unknown",
            "the length-stash counters could not be read; the summary may undercount until a later good read restores the exact cumulative totals",
        );
        }
    }
}
