//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: resighting pending rows.

use super::*;

impl NativeBinder {
    /// One bounded re-sight pass over the domain's owed queue, in
    /// queue order: at most [`RESIGHT_VISITS_PER_PASS`] popped rows
    /// get their live lookup, and at most
    /// [`RESIGHT_QUERIES_PER_PASS`] live hits are queried, then the
    /// pass completion stamp for every row this pass sighted. A miss
    /// stamps its attempt; a hit past an allowance goes back to the
    /// queue. A row with an exit retry owed runs its exit scan before
    /// any live lookup (sighted rows keep their sighting); the scan
    /// spends no query. An unflagged row predating its live hit runs
    /// the same exit scan first, like a first read. The pass reports
    /// [`ResightOutcome::Incomplete`]
    /// while owed rows remain and the next batch resumes with them; it
    /// never scans the pending rows.
    pub(super) fn resight_pass<Pin>(
        &mut self,
        index: usize,
        lookup: &dyn CallerLookup<Pin>,
        identity: &mut dyn NativeIdentity<Pin>,
    ) -> ResightOutcome {
        let current = self.domains[index].batch_seq;
        let mut visits = 0usize;
        let mut queries = 0usize;
        let mut sighted: Vec<u64> = Vec::new();
        while visits < RESIGHT_VISITS_PER_PASS {
            let Some(pos) = self.domains[index].owed.pop_front() else {
                break;
            };
            visits += 1;
            let rel = pos.saturating_sub(self.domains[index].popped) as usize;
            let Some(row_tgid) = self.domains[index]
                .pending
                .get(rel)
                .filter(|pending| {
                    pending.resight_due
                        && (pending.exit_retry_owed
                            || (pending.sighting.is_none() && pending.retained.is_none()))
                })
                .map(|pending| pending.row.host_tgid)
            else {
                // Stale or no longer owed (defensive: pops only take
                // unowed rows and `finish` clears the queue).
                if let Some(pending) = self.domains[index].pending.get_mut(rel) {
                    pending.resight_due = false;
                }
                continue;
            };
            // A deferred exit scan retries before any late live query:
            // the row's event predates the live successor, and the scan
            // spends no native query. A sighted row keeps its sighting;
            // the retry only adds the retained fallback (or clears when
            // Absent, falling through to the live lookup below).
            let mut exit_absent_this_visit = false;
            if self.domains[index]
                .pending
                .get(rel)
                .is_some_and(|pending| pending.exit_retry_owed)
            {
                let event_ns = self.domains[index]
                    .pending
                    .get(rel)
                    .map(|pending| pending.row.recorded_at_ns)
                    .expect("the row was just filtered present");
                // The flag implies a healthy read (both producers scan
                // healthy rows only); an unhealthy exit snapshot refuses
                // at decide time regardless.
                debug_assert!(
                    self.domains[index]
                        .pending
                        .get(rel)
                        .is_some_and(|pending| pending.read_healthy)
                );
                let verdict = lookup.try_exit_witnessed_caller(row_tgid, event_ns);
                if matches!(verdict, HolderScan::Deferred) {
                    // The exit scan deferred past the holder pool
                    // again: the row keeps its owed attempt for the
                    // next pass (the visit is spent, like a hit past
                    // the query allowance).
                    self.domains[index].owed.push_back(pos);
                    continue;
                }
                let state = &mut self.domains[index];
                let Some(pending) = state.pending.get_mut(rel) else {
                    continue;
                };
                pending.exit_retry_owed = false;
                if let HolderScan::Found(only) = verdict
                    && retained_candidate(&only, event_ns, self.exit_clocks_comparable)
                {
                    pending.retained = Some(only);
                    pending.retained_is_exit = true;
                    pending.resight_due = false;
                    pending.last_attempt = Some(current);
                    continue;
                }
                if pending.sighting.is_some() {
                    // The read-time sighting decides the row (with no
                    // retained fallback past an Absent scan); no live
                    // re-query is owed for it.
                    pending.resight_due = false;
                    pending.last_attempt = Some(current);
                    continue;
                }
                // Absent with no sighting: fall through to the live
                // lookup, which must not re-run the scan it just
                // answered (one scan per staging per row).
                exit_absent_this_visit = true;
            }
            let hit = lookup.live_caller(row_tgid);
            // Exit-first for rows predating the live incarnation (the
            // read path's gate): a prior incarnation's witnessed
            // interval may own the row, so consult it before spending
            // a live query. Runs ahead of the query allowance: a scan
            // spends no query and can resolve the row while queries
            // are exhausted. A retry that just answered Absent keeps
            // that answer instead of re-running its scan.
            if !exit_absent_this_visit
                && self.exit_clocks_comparable
                && let Some(caller) = hit.as_ref()
                && self.domains[index].pending.get(rel).is_some_and(|pending| {
                    pending.read_healthy && caller.first_seen_ns > pending.row.recorded_at_ns
                })
            {
                let event_ns = self.domains[index]
                    .pending
                    .get(rel)
                    .map(|pending| pending.row.recorded_at_ns)
                    .expect("the row was just filtered present");
                match lookup.try_exit_witnessed_caller(row_tgid, event_ns) {
                    HolderScan::Found(only)
                        if retained_candidate(&only, event_ns, self.exit_clocks_comparable) =>
                    {
                        let state = &mut self.domains[index];
                        let Some(pending) = state.pending.get_mut(rel) else {
                            continue;
                        };
                        pending.retained = Some(only);
                        pending.retained_is_exit = true;
                        pending.resight_due = false;
                        pending.last_attempt = Some(current);
                        continue;
                    }
                    HolderScan::Deferred => {
                        let state = &mut self.domains[index];
                        if let Some(pending) = state.pending.get_mut(rel) {
                            pending.exit_retry_owed = true;
                        }
                        self.domains[index].owed.push_back(pos);
                        continue;
                    }
                    HolderScan::Found(_) | HolderScan::Absent => {}
                }
            }
            if hit.is_some() && queries >= RESIGHT_QUERIES_PER_PASS {
                // A hit past the query allowance stays owed for the
                // next pass while later rows are still visited.
                self.domains[index].owed.push_back(pos);
                continue;
            }
            let state = &mut self.domains[index];
            let Some(pending) = state.pending.get_mut(rel) else {
                continue;
            };
            if !pending.resight_due {
                continue;
            }
            match hit {
                None => {
                    // The caller may have exited between the read and
                    // this pass: a retained lifetime that its exit
                    // evidence (arrived since the read) now closes
                    // around the row carries it. No query is spent.
                    // Only a kernel-witnessed exit qualifies here: the
                    // general fallback's custody gate belongs to the
                    // row's own read. A row read while unhealthy
                    // carries that health and never resolves here,
                    // even on a healthy pass. A row whose exit retry
                    // just answered Absent above keeps that answer
                    // instead of re-running the scan in this visit.
                    let event_ns = pending.row.recorded_at_ns;
                    let verdict = if exit_absent_this_visit {
                        HolderScan::Absent
                    } else if pending.read_healthy {
                        lookup.try_exit_witnessed_caller(row_tgid, event_ns)
                    } else {
                        HolderScan::Absent
                    };
                    if matches!(verdict, HolderScan::Deferred) {
                        // The exit scan deferred past the holder pool
                        // (or on queued hooks): the row keeps its owed
                        // attempt for the next pass (the visit is
                        // spent, like a hit past the query allowance),
                        // tagged for the exit-first retry so a live
                        // successor that arrives before the next pass
                        // never jumps the row's own exit interval.
                        pending.exit_retry_owed = true;
                        self.domains[index].owed.push_back(pos);
                        continue;
                    }
                    pending.resight_due = false;
                    pending.last_attempt = Some(current);
                    if let HolderScan::Found(only) = verdict
                        && retained_candidate(&only, event_ns, self.exit_clocks_comparable)
                    {
                        pending.retained = Some(only);
                        pending.retained_is_exit = true;
                    }
                }
                Some(caller) => {
                    queries += 1;
                    pending.resight_due = false;
                    pending.last_attempt = Some(current);
                    pending.sighting = Some(Sighting {
                        caller: caller.id,
                        first_seen_ns: caller.first_seen_ns,
                        unchanged_ns: caller.unchanged_ns,
                        query: identity.query_cookie(pending.row.domain, caller.pin),
                        late: true,
                        sighted_ns: None,
                    });
                    sighted.push(pos);
                }
            }
        }
        // Pass completion, read after every query: it covers each
        // query's completion, so horizons past it are past them.
        let completed = if sighted.is_empty() {
            None
        } else {
            self.resight_stamp()
        };
        // A modeled clock that answers nothing: the queries ran but
        // their completion is unstamped, so the late answers carry no
        // authority and must not decide against the pre-query
        // horizons. The spent queries are kept spent and every
        // sighted row goes back to the owed queue: the next pass
        // retries them within the same bounded allowances. (An
        // unmodeled test clock keeps the legacy read-threshold
        // fallback below.)
        if completed.is_none() && !sighted.is_empty() && self.resight_clock_modeled() {
            let state = &mut self.domains[index];
            for pos in &sighted {
                let rel = pos.saturating_sub(state.popped) as usize;
                if let Some(pending) = state.pending.get_mut(rel) {
                    pending.sighting = None;
                    pending.last_attempt = None;
                    pending.resight_due = true;
                }
            }
            let state = &mut self.domains[index];
            for pos in sighted {
                state.owed.push_back(pos);
            }
            return ResightOutcome::Incomplete;
        }
        let state = &mut self.domains[index];
        for pos in sighted {
            let rel = pos.saturating_sub(state.popped) as usize;
            if let Some(pending) = state.pending.get_mut(rel)
                && let Some(sighting) = pending.sighting.as_mut()
            {
                sighting.sighted_ns = completed;
            }
        }
        if state.owed.is_empty() {
            ResightOutcome::Complete
        } else {
            ResightOutcome::Incomplete
        }
    }

    /// Whether the re-sight completion clock is modeled: production
    /// always reads the monotonic clock, while tests model it only
    /// once the seam is set. A modeled clock that answers nothing is
    /// a clock failure (the late answer retries); an unmodeled one is
    /// a scene that does not time its queries (the legacy
    /// read-threshold fallback).
    pub(super) fn resight_clock_modeled(&self) -> bool {
        #[cfg(test)]
        {
            self.resight_clock.is_some()
        }
        #[cfg(not(test))]
        {
            true
        }
    }

    /// When this re-sight pass's queries completed: the monotonic
    /// clock read after the last query (`None` when the clock read
    /// failed — or the test seam is unset).
    pub(super) fn resight_stamp(&self) -> Option<u64> {
        #[cfg(test)]
        let completed = self.resight_clock.and_then(|clock| clock());
        #[cfg(not(test))]
        let completed = crate::attach::monotonic_ns().and_then(stamp);
        completed
    }

    #[cfg(test)]
    pub(crate) fn set_current_binding_clock(&mut self, clock: fn() -> Option<u64>) {
        self.current_binding_clock = Some(clock);
    }

    #[cfg(test)]
    pub(crate) fn set_resight_clock(&mut self, clock: fn() -> Option<u64>) {
        self.resight_clock = Some(clock);
    }
}
