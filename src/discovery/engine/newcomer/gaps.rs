//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/newcomer.rs

use super::*;

impl Engine {
    /// Prove kernel-thread generations listed by initial discovery, so their
    /// exits skip the gap ledger even before the first live-tick walk runs.
    /// Newcomer bounds stay tick-owned: only the kthread ledger seeds here,
    /// bounded like the tick classifier, at the capture origin. Residual
    /// window (discovery -> end of first walk): a kernel thread born after
    /// discovery that exits before the first walk lists it is never proved,
    /// so its exit still gaps.
    pub(in crate::discovery::engine) fn seed_initial_kernel_threads(&mut self, pids: &[u32]) {
        for pid in pids {
            if self.newcomer.known_kernel_threads.len() >= MAX_SCAN_PIDS {
                break;
            }
            if pid_is_kernel_thread(self.inputs.proc_root(), *pid) {
                self.newcomer.known_kernel_threads.insert(*pid, 0);
            }
        }
    }

    /// Newcomer bookkeeping for one complete scope walk that started at
    /// `walk_start` and ended at `walk_end`, listing exactly `live`.
    /// Newcomer arrival marks track the same live scope: a departed pid's
    /// mark is arrival evidence for a generation that can never arrive.
    /// Fail-closed first: an unadmitted departed birth gaps here, so a
    /// short-lived descendant whose exit lands past the terminal drain
    /// still gaps instead of vanishing silently. Then every newly listed
    /// pid takes the start of the previous walk (which did not list it) as
    /// its generation bound, or 0 on the first walk.
    pub(in crate::discovery::engine) fn note_scope_walk(
        &mut self,
        live: &BTreeSet<u32>,
        walk_start: Option<u64>,
        walk_end: Option<u64>,
    ) {
        let previous_walk = self.newcomer.last_scope_walk;
        let previous_start = previous_walk.and_then(|(start, _)| start);
        self.newcomer.last_scope_walk = Some((walk_start, walk_end));
        self.close_pruned_newcomer_gaps(live);
        self.newcomer
            .newcomer_first_seen
            .retain(|pid, _| live.contains(pid));
        self.newcomer
            .newcomer_counted
            .retain(|pid, _| live.contains(pid));
        if !self.admits_generations() {
            return;
        }
        let bound = previous_start.unwrap_or(0);
        // A failed clock sample is neither capture origin nor
        // eternity: the kthread exclusion keeps only known bounds. A
        // departure the walk observed absent is bounded above by the
        // walk end, or — when the end sample failed — by the walk
        // start the absence provably postdates; with neither sample
        // the uncertain history entry is declined (a delayed exit then
        // counts, fail-closed). Likewise a newly listed kthread earns
        // its live proof under the previous walk's start, or 0 on the
        // first walk (capture origin); a failed previous start falls
        // back to this walk's start, and with neither the live proof
        // is declined. The scope listing keeps `bound` (0 there only
        // tightens the relist guard toward counting; newcomer bounds
        // are unchanged).
        let upper = walk_end.or(walk_start);
        let proof_lower = if previous_walk.is_none() {
            Some(0)
        } else {
            previous_start.or(walk_start)
        };
        // Departed proved kthreads leave the live set for the bounded
        // history: their delayed exits still skip by interval, while a
        // later user generation reusing the pid counts. This runs after
        // the prune sweep above, so a kthread's own mark (which never
        // forms outside hand-built tests) still skips there.
        let departed: Vec<(u32, u64)> = self
            .newcomer
            .known_kernel_threads
            .iter()
            .filter(|(pid, _)| !live.contains(pid))
            .map(|(pid, lower)| (*pid, *lower))
            .collect();
        for (pid, lower) in departed {
            self.newcomer.known_kernel_threads.remove(&pid);
            if let Some(upper) = upper {
                self.remember_departed_kthread(pid, lower, upper);
            }
        }
        self.newcomer
            .scope_listed_since
            .retain(|pid, _| live.contains(pid));
        for pid in live {
            if !self.newcomer.scope_listed_since.contains_key(pid) {
                self.classify_newly_listed_pid(*pid, proof_lower);
            }
            self.newcomer
                .scope_listed_since
                .entry(*pid)
                .or_insert(bound);
        }
    }

    /// Classify one newly listed pid for the kernel-thread ledger
    /// exclusion: a proven kthread joins the live set under its
    /// generation bound (its exit never gaps), a user pid leaves it
    /// (PID reuse never inherits the live mark; the old generation's
    /// interval stays in the departed history for delayed exits).
    /// Fail-closed: past the bound new marks drop, and a kthread with
    /// no known generation bound earns no live proof.
    pub(in crate::discovery::engine) fn classify_newly_listed_pid(
        &mut self,
        pid: u32,
        proof_lower: Option<u64>,
    ) {
        if pid_is_kernel_thread(self.inputs.proc_root(), pid) {
            if let Some(lower) = proof_lower
                && self.newcomer.known_kernel_threads.len() < MAX_SCAN_PIDS
            {
                self.newcomer.known_kernel_threads.insert(pid, lower);
            }
        } else {
            self.newcomer.known_kernel_threads.remove(&pid);
        }
    }

    /// True when an exit record for `pid` at `hook_ts` belongs to a
    /// proved kthread generation: the live proof covers exits at or
    /// past its generation bound, and the departed history covers
    /// exits inside its recorded interval. A relisted pid's current
    /// generation bound rejects history matches at or past it — those
    /// exits could be the new generation, so they count
    /// (fail-closed). Unknown pids count.
    pub(in crate::discovery::engine) fn is_proved_kthread_exit(
        &self,
        pid: u32,
        hook_ts: u64,
    ) -> bool {
        if let Some(lower) = self.newcomer.known_kernel_threads.get(&pid)
            && hook_ts >= *lower
        {
            return true;
        }
        if let Some(current) = self.newcomer.scope_listed_since.get(&pid)
            && hook_ts >= *current
        {
            return false;
        }
        self.newcomer
            .departed_kernel_threads
            .range((pid, 0, 0)..=(pid, hook_ts, u64::MAX))
            .any(|(_, _, upper)| hook_ts <= *upper)
    }

    /// Records one departed proved-kthread generation for delayed-exit
    /// matching. Past the bound the oldest interval is evicted first:
    /// its delayed exit then counts (fail-closed), and departed
    /// entries never block fresh live exemptions.
    pub(in crate::discovery::engine) fn remember_departed_kthread(
        &mut self,
        pid: u32,
        lower: u64,
        upper: u64,
    ) {
        if lower > upper {
            return;
        }
        if self
            .newcomer
            .departed_kernel_threads
            .contains(&(pid, lower, upper))
        {
            return;
        }
        if self.newcomer.departed_kernel_threads.len() >= MAX_SCAN_PIDS
            && let Some(oldest) = self
                .newcomer
                .departed_kernel_threads
                .iter()
                .min_by(|a, b| (a.1, a.2, a.0).cmp(&(b.1, b.2, b.0)))
                .copied()
        {
            self.newcomer.departed_kernel_threads.remove(&oldest);
        }
        self.newcomer
            .departed_kernel_threads
            .insert((pid, lower, upper));
    }

    /// Fail-closed births: every diff-discovered newcomer mark for a pid
    /// no longer live whose generation never admitted and never counted
    /// (by a drained exit or the end-of-run sweep) counts one descendant
    /// gap. A short-lived descendant whose exit record lands past the
    /// terminal drain still gaps here, so an unprearmed fork workload with
    /// missing calls can never read COMPLETE. The pruned marks are
    /// forgotten, so a repeated sweep never recounts; a generation counted
    /// here or at finish is remembered with its bounds, so its late exit
    /// stays single-counted while a reused pid counts its own generation.
    /// PID scope never admits generations and counts nothing.
    pub(in crate::discovery::engine) fn close_pruned_newcomer_gaps(
        &mut self,
        live: &BTreeSet<u32>,
    ) {
        if !self.admits_generations() {
            return;
        }
        let upper = self
            .newcomer
            .last_scope_walk
            .and_then(|(_, end)| end)
            .unwrap_or(u64::MAX);
        let pruned: Vec<u32> = self
            .newcomer
            .newcomer_first_seen
            .keys()
            .filter(|pid| !live.contains(pid))
            .copied()
            .collect();
        for pid in pruned {
            self.newcomer.newcomer_first_seen.remove(&pid);
            let counted = self.newcomer.newcomer_counted.remove(&pid);
            if counted == Some(NewcomerGapCount::Exit) {
                continue;
            }
            // Belt-and-braces: marks never form for live proven
            // kthreads, but a mark that somehow names one still
            // never gaps.
            if self.newcomer.known_kernel_threads.contains_key(&pid) {
                continue;
            }
            let bound = self.newcomer_generation_bound(pid);
            self.remember_pruned_newcomer_gap(pid, bound, upper);
            if counted.is_none() {
                self.cgroup.note_descendant_gap();
            }
        }
    }

    /// Counts the end of an arrived process that was never admitted, unless it
    /// is counted already. `false` when no arrival is known, so nothing counts
    /// it. The next walk and a late exit record find it counted.
    pub(in crate::discovery::engine) fn newcomer_end_is_counted(&mut self, pid: u32) -> bool {
        if !self.admits_generations()
            || !self.newcomer.newcomer_first_seen.contains_key(&pid)
            || self.newcomer.known_kernel_threads.contains_key(&pid)
        {
            return false;
        }
        let counted = &mut self.newcomer.newcomer_counted;
        if let std::collections::btree_map::Entry::Vacant(uncounted) = counted.entry(pid) {
            uncounted.insert(NewcomerGapCount::Unscanned);
            self.cgroup.note_descendant_gap();
        }
        true
    }

    /// Records one counted pruned generation for late-exit matching. Past
    /// the bound the entry is not kept: a late exit for it may then count
    /// its birth a second time, so the overflow latches PARTIAL once.
    pub(in crate::discovery::engine) fn remember_pruned_newcomer_gap(
        &mut self,
        pid: u32,
        bound: u64,
        upper: u64,
    ) {
        if self.newcomer.newcomer_gap_pids.len() >= crate::timing::MAX_NEWCOMER_MARKS {
            if !self.newcomer.newcomer_gap_overflow {
                self.newcomer.newcomer_gap_overflow = true;
                let subject = self.ingress_subject();
                self.mark_partial(
                    subject,
                    "the bounded newcomer gap ledger overflowed; a late exit may count its birth twice",
                );
            }
            return;
        }
        self.newcomer.newcomer_gap_pids.insert((pid, bound, upper));
    }

    /// End-of-run sweep: every remaining newcomer generation that never
    /// admitted and never counted (no drained exit) counts one descendant
    /// gap, so a capture that ends with a pending birth reads PARTIAL with
    /// the named gap instead of COMPLETE. Idempotent; PID scope counts
    /// nothing.
    pub(in crate::discovery::engine) fn close_remaining_newcomer_gaps_at_finish(&mut self) {
        if !self.admits_generations() {
            return;
        }
        let remaining: Vec<u32> = self
            .newcomer
            .newcomer_first_seen
            .keys()
            .filter(|pid| !self.newcomer.newcomer_counted.contains_key(pid))
            .copied()
            .collect();
        for pid in remaining {
            // Belt-and-braces, like the prune sweep above.
            if self.newcomer.known_kernel_threads.contains_key(&pid) {
                continue;
            }
            self.newcomer
                .newcomer_counted
                .insert(pid, NewcomerGapCount::Finish);
            self.cgroup.note_descendant_gap();
        }
    }
}
