//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/newcomer.rs

use super::*;

impl Engine {
    /// Retires one view's pins from a candidate set, or keeps them
    /// with a named gap when the generation is unreadable (fail
    /// closed: leak-then-prove beats retire-then-lose). The gap row
    /// is fixed text, so repeat deferrals dedupe to one row.
    pub(in crate::discovery::engine) fn retire_view_or_keep_with_gap(
        &mut self,
        pins: &mut crate::discovery::identity::PinnedObjects,
        view: ProcessViewId,
        keep: &BTreeSet<PinnedObjectId>,
    ) {
        match self.retirement_proof_for(view) {
            Some(proof) => {
                pins.retire_view_except_proven(view, proof, keep);
            }
            None => {
                self.mark_partial(
                    "live discovery generation",
                    "a queued retirement could not verify the generation when applied; its committed pins were kept",
                );
            }
        }
    }

    /// Marks one diff-discovered newcomer's arrival (first diff wins; later
    /// diffs keep the earliest mark). Past the mark cap the mark drops and
    /// counts itself — those admissions sample clock-unknown, never zero.
    pub(in crate::discovery::engine) fn mark_newcomer_arrival(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
    ) {
        if crate::process::child::is_helper(pid, now_ns) {
            return;
        }
        let since = self.unseen.earliest_end(pid);
        if !self.unseen.wait_for(pid, now_ns, since) {
            self.newcomer.newcomer_ages.note_mark_dropped();
        }
    }

    /// The process under `pid` arrived and was neither scanned nor seen to end.
    pub(in crate::discovery::engine) fn still_waits(&self, pid: u32) -> bool {
        self.newcomer.lost_some()
            || (self.unseen.waiting().contains_key(&pid) && !self.unseen.has_ended(pid))
    }

    /// Every process that arrived was scanned, or its exit was counted.
    pub(in crate::discovery::engine) fn none_waits(&self) -> bool {
        !self.newcomer.lost_some() && self.unseen.none_waits()
    }

    /// Samples one newcomer admission age: first-observed-ready minus
    /// first-seen, in whole milliseconds. First-seen is the earliest known
    /// mark (a loader event can queue a refresh before the diff finds the
    /// pid, or after — either order keeps the earlier observation).
    pub(in crate::discovery::engine) fn sample_newcomer_admission(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
    ) {
        let refresh_seen = self
            .refresh_queue
            .get(&pid)
            .and_then(|request| request.first_seen_ns);
        let mark = self.unseen.waiting().get(&pid).copied();
        let diff_seen = mark.flatten();
        let seen = match (refresh_seen, diff_seen) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        self.newcomer
            .newcomer_ages
            .note_admitted(newcomer_age_ms(seen, now_ns));
        self.unseen.settle(pid);
    }
}

impl Engine {
    /// Newcomer queue-age evidence with pending counts sampled at `now_ns`
    /// (the caller's clock poll, scheduler style; `None` samples pending
    /// ages unknown). Admissions and drops are cumulative; pending and the
    /// oldest pending age describe this instant.
    pub fn newcomer_stats(&self, now_ns: Option<u64>) -> crate::timing::NewcomerStats {
        let mut stats = self.newcomer.newcomer_ages.clone();
        // Pending is the union of the two queues: a diff newcomer with a
        // queued refresh waits once, not twice.
        // A mark whose exit already drained is a gone generation, kept only
        // until its pid leaves the scope: it is not pending.
        let pending_mark = |pid: &u32| !self.unseen.has_ended(*pid);
        let mut pending = self
            .unseen
            .waiting()
            .keys()
            .filter(|pid| pending_mark(pid))
            .count() as u64;
        for pid in self.refresh_queue.keys() {
            if !(self.unseen.waiting().contains_key(pid) && pending_mark(pid)) {
                pending = pending.saturating_add(1);
            }
        }
        stats.pending = pending;
        let mut oldest: Option<u64> = None;
        for seen in self
            .refresh_queue
            .values()
            .map(|request| request.first_seen_ns)
            .chain(
                self.unseen
                    .waiting()
                    .iter()
                    .filter(|(pid, _)| pending_mark(pid))
                    .map(|(_, seen)| *seen),
            )
            .flatten()
        {
            let age = newcomer_age_ms(Some(seen), now_ns);
            oldest = match (oldest, age) {
                (Some(known), Some(age)) => Some(known.max(age)),
                (None, age) => age,
                (known, None) => known,
            };
        }
        stats.oldest_pending_age_ms = oldest;
        stats
    }
}
