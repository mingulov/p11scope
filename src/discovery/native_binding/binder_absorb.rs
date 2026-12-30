//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Binder: lifecycle and witness absorption.

use super::*;

impl NativeBinder {
    /// Tests only: production passes the current exit witness explicitly.
    #[cfg(test)]
    pub(crate) fn absorb_lifecycle(&mut self, batch: &DiscoveryBatch) {
        self.absorb_lifecycle_with_validator(batch, None);
    }

    /// [`Self::absorb_lifecycle`] with the current exit witness for
    /// the decisions it releases: exit snapshots revalidate against
    /// it, and refuse without one. The caller notes this batch's own
    /// exits before absorbing, so the witness is current through it.
    pub(crate) fn absorb_lifecycle_with_validator(
        &mut self,
        batch: &DiscoveryBatch,
        exit_validator: Option<&dyn ExitWitnessValidator>,
    ) {
        let index = self.domain_index(batch.domain);
        self.domains[index].decision_owed = false;
        let limit = self.limits.exec_tgids;
        let state = &mut self.domains[index];
        for record in &batch.records {
            if record.kind != DISCOVERY_KIND_EXEC {
                continue;
            }
            let tgid = (record.pid_tgid >> 32) as u32;
            let ts = record.hook_ts_ns;
            if !state.exec_ns.contains_key(&tgid) && state.exec_ns.len() >= limit {
                // An exec the table cannot remember is a lost record.
                state.note_loss(ts);
                continue;
            }
            state
                .exec_ns
                .entry(tgid)
                .or_insert(ExecTimes::first(ts))
                .note(ts);
        }
        if batch.failure.is_some() {
            state.note_loss(batch.finished_ns);
        }
        if batch.drained()
            && let Some(started) = stamp(batch.started_ns)
        {
            state.lifecycle_ns = Some(state.lifecycle_ns.map_or(started, |was| was.max(started)));
        }
        state.batch_seq += 1;
        self.decide_ready(index, exit_validator);
    }

    /// One witness read: its health (read before its rows) covers earlier
    /// reads; each row is decided at once from a cached exact image, or
    /// sighted (live incarnation plus cookie query, now) and decided once
    /// both horizons cover its read. Rows absorbed while no live
    /// incarnation held their tgid join the owed queue and are
    /// re-sighted by later witness batches until they decide, so a
    /// caller admitted before the horizons arrive still binds (late
    /// binding); rows with a retained fallback keep their read-time
    /// verdict path. Each batch visits at most
    /// [`RESIGHT_VISITS_PER_PASS`] owed rows and queries at most
    /// [`RESIGHT_QUERIES_PER_PASS`] of them, and reports
    /// [`ResightOutcome::Incomplete`] when owed rows remain; the next
    /// batch resumes with them. A re-sighted row decides only once both
    /// horizons started strictly after its query completed.
    /// Tests only: production passes the current exit witness explicitly.
    #[cfg(test)]
    pub(crate) fn absorb_witnesses<Pin>(
        &mut self,
        batch: &WitnessBatch,
        lookup: &dyn CallerLookup<Pin>,
        identity: &mut dyn NativeIdentity<Pin>,
    ) -> ResightOutcome {
        self.absorb_witnesses_with_validator(batch, lookup, identity, None)
    }

    /// [`Self::absorb_witnesses`] with the current exit witness for
    /// the decisions it releases: exit snapshots revalidate against
    /// it, and refuse without one.
    pub(crate) fn absorb_witnesses_with_validator<Pin>(
        &mut self,
        batch: &WitnessBatch,
        lookup: &dyn CallerLookup<Pin>,
        identity: &mut dyn NativeIdentity<Pin>,
        exit_validator: Option<&dyn ExitWitnessValidator>,
    ) -> ResightOutcome {
        let index = self.domain_index(batch.domain);
        self.domains[index].batch_seq += 1;
        self.domains[index].decision_owed = false;
        let limits = self.limits;
        let state = &mut self.domains[index];
        let metadata_health = batch.phase == crate::attach::capture::CapturePhase::Active
            && batch.health.failures.is_empty()
            && batch.health.discovery_counters.is_some()
            && batch.health_unproven.is_none()
            && batch.health_regression.is_none()
            && !batch.unsettled;
        match stamp(batch.health_read_ns) {
            Some(read)
                if state
                    .metadata_health_ns
                    .is_none_or(|previous| read > previous) =>
            {
                state.metadata_health_ns = Some(read);
                state.metadata_health_proven = metadata_health;
            }
            Some(read) if state.metadata_health_ns == Some(read) && !metadata_health => {
                state.metadata_health_proven = false;
            }
            None => state.metadata_health_proven = false,
            _ => {}
        }
        if let Some(counters) = batch.health.discovery_counters {
            if crate::attach::capture::ring_loss_rose(state.ring_loss, Some(counters)).is_some()
                || batch.health.malformed_discovery > state.malformed
            {
                state.note_loss(batch.health_read_ns);
            }
            state.ring_loss = state.ring_loss.max(counters[0]);
            state.malformed = state.malformed.max(batch.health.malformed_discovery);
            if let Some(read) = stamp(batch.health_read_ns) {
                state.health_ns = Some(state.health_ns.map_or(read, |was| was.max(read)));
            }
        }
        self.ask_again(index, lookup);
        // The re-sight pass runs before the read loop: rows this batch
        // newly reads were just attempted by the read-time lookup, so
        // the pass only owes rows carried from earlier batches.
        let outcome = self.resight_pass(index, lookup, identity);
        let read_ns = stamp(batch.rows_read_ns);
        // Every row of this read carries its health: an unhealthy
        // capture cannot prove a hook was not missed, so an exit
        // snapshot from this read never binds, here or on a later
        // healthy re-sight. The PID fallback never consults it.
        let read_healthy = batch.health.failures.is_empty()
            && batch.health_unproven.is_none()
            && batch.health_regression.is_none();
        self.census.integrity += batch.integrity.len() as u64;
        for row in &batch.rows {
            self.census.rows += 1;
            let state = &mut self.domains[index];
            let cookie = row.cookie();
            if let Some(caller) = state
                .cookies
                .get(&cookie)
                .and_then(|execs| execs.get(&row.exec_id()))
                .and_then(|seen| seen.bound)
            {
                self.record(row.clone(), Binding::Bound(caller));
                continue;
            }
            if !state.cookies.contains_key(&cookie) && state.cookies.len() >= limits.cookies
                || state.pending.len() >= limits.pending
            {
                self.record(row.clone(), Binding::Unbound(UnboundReason::Capacity));
                continue;
            }
            let seen = state
                .cookies
                .entry(cookie)
                .or_default()
                .entry(row.exec_id())
                .or_default();
            seen.last_t0_ns = seen.last_t0_ns.max(row.recorded_at_ns);
            seen.last_tgid = row.host_tgid;
            let live = lookup.live_caller(row.host_tgid);
            // Exit-first: a row predating the live incarnation may
            // belong to a prior incarnation's witnessed exit interval,
            // so consult it before spending a live cookie query that a
            // successor's ticket would only mismatch. Healthy reads
            // only: incomplete exit evidence must not select the
            // retained path. A deferral owes the exit-first retry; any
            // other answer falls through to the live query below.
            let mut exit_hit: Option<RetainedCaller> = None;
            let mut exit_deferred = false;
            if self.exit_clocks_comparable
                && read_healthy
                && live
                    .as_ref()
                    .is_some_and(|caller| caller.first_seen_ns > row.recorded_at_ns)
            {
                match lookup.try_exit_witnessed_caller(row.host_tgid, row.recorded_at_ns) {
                    HolderScan::Found(witnessed)
                        if retained_candidate(
                            &witnessed,
                            row.recorded_at_ns,
                            self.exit_clocks_comparable,
                        ) =>
                    {
                        exit_hit = Some(witnessed);
                    }
                    HolderScan::Deferred => exit_deferred = true,
                    HolderScan::Found(_) | HolderScan::Absent => {}
                }
            }
            let sighting = if exit_hit.is_some() || exit_deferred {
                None
            } else {
                live.map(|caller| Sighting {
                    caller: caller.id,
                    first_seen_ns: caller.first_seen_ns,
                    unchanged_ns: caller.unchanged_ns,
                    query: identity.query_cookie(row.domain, caller.pin),
                    // A read-time sighting is decided against the row's
                    // read; only a late sighting carries its own query
                    // completion threshold.
                    late: false,
                    sighted_ns: None,
                })
            };
            // A row with no live answer may still bind through the one
            // unambiguous retained incarnation; anything else keeps its
            // live-miss gap at decision time.
            let needs_retained = sighting
                .as_ref()
                .is_none_or(|sighting| matches!(sighting.query, CookieQuery::Exited));
            let retained = if let Some(witnessed) = exit_hit {
                Some((witnessed, true))
            } else if exit_deferred {
                None
            } else {
                needs_retained
                    .then(|| lookup.retained_callers(row.host_tgid))
                    .and_then(|held| {
                        let [only] = held.as_slice() else {
                            return None;
                        };
                        retained_candidate(only, row.recorded_at_ns, self.exit_clocks_comparable)
                            .then_some((*only, false))
                    })
                    .or_else(|| {
                        if !(needs_retained && read_healthy) {
                            return None;
                        }
                        match lookup.try_exit_witnessed_caller(row.host_tgid, row.recorded_at_ns) {
                            HolderScan::Found(witnessed)
                                if retained_candidate(
                                    &witnessed,
                                    row.recorded_at_ns,
                                    self.exit_clocks_comparable,
                                ) =>
                            {
                                Some((witnessed, true))
                            }
                            HolderScan::Deferred => {
                                exit_deferred = true;
                                None
                            }
                            HolderScan::Found(_) | HolderScan::Absent => None,
                        }
                    })
            };
            let (retained, retained_is_exit) = retained
                .map_or((None, false), |(snapshot, is_exit)| {
                    (Some(snapshot), is_exit)
                });
            // A row without a read-time sighting or a retained
            // fallback joins the owed queue: the read-time lookup was
            // only good at read time, and the row must not decide
            // sightingless before a pass attempts it. (The pass above
            // already ran, so the attempt lands on a later batch.) A
            // row whose exit scan deferred past the holder pool joins
            // too: the re-sight pass retries it with a fresh pool.
            let due = (sighting.is_none() && retained.is_none()) || exit_deferred;
            if due {
                state.owed.push_back(state.next_pos);
            }
            state.pending.push_back(Pending {
                row: row.clone(),
                read_ns,
                sighting,
                retained,
                retained_is_exit,
                read_healthy,
                resight_due: due,
                exit_retry_owed: exit_deferred,
                last_attempt: None,
                told: None,
            });
            state.next_pos += 1;
            self.census.pending += 1;
        }
        self.decide_ready(index, exit_validator);
        outcome
    }
}
