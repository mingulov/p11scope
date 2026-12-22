//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
        if self.newcomer.newcomer_first_seen.contains_key(&pid) {
            return;
        }
        // Kernel threads never count: a currently listed pid the
        // walks proved a kernel thread takes no arrival mark, so its
        // departure never gaps at prune or finish. Only live
        // walk-observed state judges here: departed proofs live in
        // the history below and never block a reused pid's mark.
        // Fail-closed: unknown pids mark on.
        if self.newcomer.known_kernel_threads.contains_key(&pid) {
            return;
        }
        if self.newcomer.newcomer_first_seen.len() >= crate::timing::MAX_NEWCOMER_MARKS {
            self.newcomer.newcomer_ages.note_mark_dropped();
            return;
        }
        self.newcomer.newcomer_first_seen.insert(pid, now_ns);
        // An exit drained before the mark, inside this generation's bound
        // (e.g. between the walk that listed the pid and this stamp), is
        // this generation's exit: it already counted the gap. An exit
        // already attributed to another generation (an old generation that
        // exited during the walk that pruned it) is never claimed again.
        let bound = self.newcomer_generation_bound(pid);
        let claimed = self.leader_exit.unclaimed_exit(pid, bound);
        if let Some(exit) = claimed {
            self.leader_exit.claim_exit(pid, exit);
            self.newcomer
                .newcomer_counted
                .insert(pid, NewcomerGapCount::Exit);
        }
    }

    /// Lower bound of the live generation of `pid`: the start of the last
    /// scope walk that did not list it, or 0 (capture start) when it was
    /// listed from the first walk on.
    pub(in crate::discovery::engine) fn newcomer_generation_bound(&self, pid: u32) -> u64 {
        self.newcomer
            .scope_listed_since
            .get(&pid)
            .copied()
            .unwrap_or(0)
    }

    /// Matches one drained unmatched exit for `pid` at `hook_ts` to a
    /// newcomer generation. A live mark matches when the exit is at or
    /// after its generation bound: the first such exit flags it exit
    /// matched (no longer pending); `true` when its gap was already counted.
    /// Otherwise a pruned generation whose bounds contain the exit matches
    /// and retires (`true`: counted at prune). `false`: no counted
    /// generation, so the exit gaps on its own (and stays claimable by a
    /// mark that the next walk takes for its generation). A matched exit is
    /// consumed: it belongs to that one generation only. Called right after
    /// the exit entered the ledger, so the consumed set stays a subset.
    pub(in crate::discovery::engine) fn match_newcomer_exit(
        &mut self,
        pid: u32,
        hook_ts: u64,
    ) -> bool {
        if self.newcomer.newcomer_first_seen.contains_key(&pid)
            && self.newcomer_generation_bound(pid) <= hook_ts
        {
            self.leader_exit.claim_exit(pid, hook_ts);
            // The exit proves this generation ended: reclaim the dead
            // entry's bounded slot (a successor's renewal keeps it).
            // A reclaimed refresh drops its poll with it: no rescan
            // is owed for a generation that ended.
            if self.refresh_queue.reclaim_on_exit(pid, hook_ts) {
                self.turnover.settle_poll(pid);
            }
            return self
                .newcomer
                .newcomer_counted
                .insert(pid, NewcomerGapCount::Exit)
                .is_some();
        }
        let pruned = self
            .newcomer
            .newcomer_gap_pids
            .range((pid, 0, 0)..=(pid, hook_ts, u64::MAX))
            .find(|(_, _, upper)| hook_ts <= *upper)
            .copied();
        if let Some(entry) = pruned {
            self.newcomer.newcomer_gap_pids.remove(&entry);
            self.leader_exit.claim_exit(pid, hook_ts);
            return true;
        }
        false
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
        let mark = self.newcomer.newcomer_first_seen.get(&pid).copied();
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
        self.newcomer.newcomer_first_seen.remove(&pid);
        self.newcomer.newcomer_counted.remove(&pid);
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
        let pending_mark =
            |pid: &u32| self.newcomer.newcomer_counted.get(pid) != Some(&NewcomerGapCount::Exit);
        let mut pending = self
            .newcomer
            .newcomer_first_seen
            .keys()
            .filter(|pid| pending_mark(pid))
            .count() as u64;
        for pid in self.refresh_queue.keys() {
            if !(self.newcomer.newcomer_first_seen.contains_key(pid) && pending_mark(pid)) {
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
                self.newcomer
                    .newcomer_first_seen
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
