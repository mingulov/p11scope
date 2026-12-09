//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    pub(crate) fn with_trace_frame<S: TraceIo, T>(
        &mut self,
        session: &mut S,
        run: impl FnOnce(&mut Self, &mut S, &mut TraceWorkTicket) -> Result<T>,
    ) -> Result<T> {
        self.note_graph_inputs_mutated();
        let Some(proof) = session.proof().cloned() else {
            return run(self, session, &mut TraceWorkTicket::default());
        };
        if self
            .trace_owner
            .as_ref()
            .is_some_and(|owner| !owner.same_allocation(&proof))
        {
            return run(self, session, &mut TraceWorkTicket::default());
        }
        if let Some(active) = &self.trace_active {
            return run(self, session, &mut active.clone());
        }
        self.trace_owner = Some(proof.clone());
        let prior_deadline = self.trace_frame_deadline_ns;
        let mut work = TraceWorkTicket::default();
        if let Some(start) = proof.now()
            && let Some(frame) = start.checked_add(self.frame_work_budget_ns)
            && let Some(proof_end) = start.checked_add(5_000_000)
        {
            let frame = prior_deadline.map_or(frame, |prior| prior.min(frame));
            let frame = self
                .frame_deadline_ns
                .map_or(frame, |prior| prior.min(frame));
            self.trace_frame_deadline_ns = Some(frame);
            work = TraceWorkTicket::new(
                proof.clone(),
                start,
                frame.min(proof_end),
                false,
                self.cancel_flag.clone(),
            );
        } else {
            proof.invalidate_cgroup_work();
        }
        self.trace_active = Some(work.clone());
        let result = run(self, session, &mut work);
        work.close();
        self.trace_active = None;
        self.trace_frame_deadline_ns = prior_deadline;
        result
    }

    pub(super) fn drop_trace_seed(&mut self, id: SeedId) {
        if let Some(candidate) = self.trace_seeds.remove(&id) {
            if self.trace_by_view.get(&candidate.body.view_id()) == Some(&id) {
                self.trace_by_view.remove(&candidate.body.view_id());
            }
            // No ledger guard is held while dropping the sole reservation.
            drop(candidate);
        }
    }

    pub(super) fn next_trace_seed(&self, cursor: Option<SeedId>) -> Option<SeedId> {
        use std::ops::Bound::{Excluded, Unbounded};
        match cursor {
            Some(id) => self
                .trace_seeds
                .range((Excluded(id), Unbounded))
                .next()
                .map(|(id, _)| *id),
            None => self.trace_seeds.keys().next().copied(),
        }
    }

    pub(super) fn trace_provider_associated(&self, view: &ProcessView) -> bool {
        self.trace_provider_views
            .get(&view.id())
            .is_some_and(|admission| admission.same_allocation(&view.view_admission()))
    }

    /// A provider association selects work, never executable proof. The ordinary
    /// cursor still visits every retained view; the two classes alternate turns.
    /// Health peeks the same selection without advancing either class.
    pub(super) fn next_trace_view(
        &mut self,
        proof: &ProofSession,
        work: &TraceWorkTicket,
    ) -> std::result::Result<Option<(usize, bool)>, TraceWorkError> {
        use std::ops::Bound::{Excluded, Unbounded};
        if self.views.is_empty() {
            return Ok(None);
        }
        if !matches!(self.scope, Scope::System) || proof.is_cgroup() {
            return Ok(Some((self.trace_view_cursor % self.views.len(), false)));
        }
        if self.trace_provider_turn {
            let mut cursor = self.trace_provider_cursor;
            let mut remaining = self.trace_provider_views.len();
            while remaining != 0 {
                work.check(proof)?;
                let next = cursor
                    .and_then(|id| {
                        self.trace_provider_views
                            .range((Excluded(id), Unbounded))
                            .next()
                            .map(|(id, _)| *id)
                    })
                    .or_else(|| {
                        self.trace_provider_views
                            .first_key_value()
                            .map(|(id, _)| *id)
                    });
                let Some(id) = next else { break };
                if let Some(position) = self.views.iter().position(|view| view.id() == id)
                    && self.trace_provider_associated(&self.views[position])
                {
                    work.check(proof)?;
                    return Ok(Some((position, true)));
                }
                // A stale/reused ID or vanished association is only a discarded
                // hint. Pruning progresses even if this ticket later expires.
                self.trace_provider_views.remove(&id);
                cursor = Some(id);
                remaining -= 1;
            }
        }
        work.check(proof)?;
        Ok(Some((self.trace_view_cursor % self.views.len(), false)))
    }

    pub(super) fn advance_trace_phase(&mut self) {
        self.trace_phase = match self.trace_phase {
            TracePhase::Arming => TracePhase::Health,
            TracePhase::Health => TracePhase::Settlement,
            TracePhase::Settlement => TracePhase::Seeding,
            TracePhase::Seeding => TracePhase::Arming,
        };
        self.trace_phase_visits = 0;
    }

    pub(crate) fn service_trace_images(
        &mut self,
        session: &impl TraceIo,
        work: &mut TraceWorkTicket,
        mut accept: impl FnMut(VerifiedTraceSeed),
    ) -> TraceServiceProgress {
        self.note_graph_inputs_mutated();
        let mut progress = TraceServiceProgress::default();
        let Some(proof) = session.proof() else {
            progress.deferred = 1;
            return progress;
        };
        let owned = self
            .trace_active
            .as_ref()
            .is_some_and(|active| active.same_allocation(work))
            || self
                .trace_terminal
                .as_ref()
                .is_some_and(|terminal| terminal.same_allocation(work));
        if !owned {
            progress.deferred = 1;
            return progress;
        }
        loop {
            let checked = if proof.is_cgroup() {
                work.cgroup_check(proof, u64::MAX)
                    .map(|_| ())
                    .map_err(Into::into)
            } else {
                work.check(proof)
            };
            if let Err(error) = checked {
                if matches!(error, TraceWorkError::Unknown(_)) {
                    proof.invalidate_cgroup_work();
                }
                progress.deferred += 1;
                break;
            }
            match self.trace_phase {
                TracePhase::Arming => {
                    if self.trace_phase_visits >= 8 {
                        self.advance_trace_phase();
                        continue;
                    }
                    let Some(id) = self.next_trace_seed(self.trace_arm_cursor) else {
                        self.trace_arm_cursor = None;
                        self.advance_trace_phase();
                        continue;
                    };
                    if work.visit(proof).is_err() {
                        progress.deferred += 1;
                        break;
                    }
                    progress.visited += 1;
                    // An attempted confirmation consumes its fair phase turn,
                    // including when the original-pin read later defers.
                    self.trace_arm_cursor = Some(id);
                    self.trace_phase_visits += 1;
                    let candidate = self.trace_seeds.get_mut(&id).expect("visited candidate");
                    let result = match &mut candidate.body {
                        TraceCandidateBody::Cgroup(registration) => self
                            .views
                            .get(candidate.position)
                            .ok_or(TraceWorkError::Unknown(TraceProofUnknown::TargetGone))
                            .and_then(|view| {
                                let status = proof.cgroup_status(registration, view, work)?;
                                self.trace_needs_health |= status.needs_health;
                                if status.needs_health {
                                    self.trace_health_seed = Some(id);
                                }
                                match status.action {
                                    CgroupAction::Sample => {
                                        session.sample_cgroup(registration, view, work)
                                    }
                                    CgroupAction::Confirm => {
                                        session.confirm_cgroup(registration, view, work)
                                    }
                                    CgroupAction::Parked => {
                                        proof.park_cgroup(
                                            registration,
                                            TraceProofUnknown::ProofPending,
                                        );
                                        Ok(())
                                    }
                                    CgroupAction::Idle => Ok(()),
                                }
                            }),
                        TraceCandidateBody::Accepted(interest) => self
                            .views
                            .get(candidate.position)
                            .ok_or(TraceProofUnknown::TargetGone)
                            .and_then(|view| proof.cgroup_interest_status(interest, view))
                            .map(|_| ())
                            .map_err(Into::into),
                        TraceCandidateBody::PidSystem(seed) => {
                            let status = self
                                .views
                                .get(candidate.position)
                                .ok_or(TraceProofUnknown::TargetGone)
                                .and_then(|view| proof.seed_status(seed, view));
                            match status {
                                Ok((true, _)) => {
                                    let view = &self.views[candidate.position];
                                    session
                                        .cookie(view.retained_pin(), work)
                                        .and_then(|cookie| {
                                            proof.confirm(seed, view, cookie).map_err(Into::into)
                                        })
                                }
                                Ok((false, needs_health)) => {
                                    self.trace_needs_health |= needs_health;
                                    Ok(())
                                }
                                Err(reason) => Err(reason.into()),
                            }
                        }
                    };
                    match result {
                        Err(TraceWorkError::Deferred) => {
                            progress.deferred += 1;
                            break;
                        }
                        Err(TraceWorkError::Unknown(reason)) => {
                            let redirect = self.trace_seeds.get(&id).and_then(|candidate| {
                                if let TraceCandidateBody::Cgroup(registration) = &candidate.body {
                                    self.views.get(candidate.position).and_then(|view| {
                                        proof
                                            .redirect_cgroup(registration, view)
                                            .map(|interest| (interest, candidate.position))
                                    })
                                } else {
                                    None
                                }
                            });
                            if let Some((interest, position)) = redirect {
                                self.drop_trace_seed(id);
                                let body = TraceCandidateBody::Accepted(interest);
                                let target = body.id();
                                // Drop an old handle before installing the replacement:
                                // its detach cannot erase a newly installed alias.
                                self.drop_trace_seed(target);
                                self.trace_by_view.insert(body.view_id(), target);
                                self.trace_seeds
                                    .insert(target, TraceCandidate { body, position });
                                continue;
                            }
                            if let Some(candidate) = self.trace_seeds.get_mut(&id)
                                && let TraceCandidateBody::Cgroup(registration) =
                                    &mut candidate.body
                                && !matches!(
                                    reason,
                                    TraceProofUnknown::TargetGone
                                        | TraceProofUnknown::AfterEvent
                                        | TraceProofUnknown::NotSeeded
                                )
                            {
                                proof.park_cgroup(registration, reason);
                            } else {
                                self.drop_trace_seed(id);
                            }
                        }
                        Ok(()) => {
                            if let Some(candidate) = self.trace_seeds.get(&id)
                                && let Some(view) = self.views.get(candidate.position)
                            {
                                match &candidate.body {
                                    TraceCandidateBody::PidSystem(seed) => {
                                        if let Ok((_, needs)) = proof.seed_status(seed, view) {
                                            self.trace_needs_health |= needs;
                                        }
                                    }
                                    TraceCandidateBody::Cgroup(registration) => {
                                        if let Ok(status) =
                                            proof.cgroup_status(registration, view, work)
                                        {
                                            self.trace_needs_health |= status.needs_health;
                                            if status.needs_health {
                                                self.trace_health_seed = Some(id);
                                            }
                                        }
                                    }
                                    TraceCandidateBody::Accepted(_) => {}
                                }
                            }
                        }
                    }
                }
                TracePhase::Health => {
                    let mut baseline_needed = false;
                    if !proof.is_cgroup()
                        && !work.terminal()
                        && !proof.has_baseline()
                        && !self.views.is_empty()
                    {
                        if work.visit(proof).is_err() {
                            progress.deferred += 1;
                            break;
                        }
                        progress.visited += 1;
                        let selection = self.next_trace_view(proof, work);
                        match selection {
                            Ok(Some((position, _))) => {
                                baseline_needed = proof.can_seed(&self.views[position]).is_ok();
                            }
                            Err(_) => {
                                progress.deferred += 1;
                                break;
                            }
                            Ok(None) => {}
                        }
                    }
                    if (self.trace_needs_health || baseline_needed) && !work.health_attempted() {
                        let result = if proof.is_cgroup() {
                            if work.visit(proof).is_err() {
                                progress.deferred += 1;
                                break;
                            }
                            progress.visited += 1;
                            // A saved demand is only a cursor into charged state.
                            // Revalidate it before any shared health syscall.
                            let demand = self.trace_health_seed.and_then(|id| {
                                self.trace_seeds.get(&id).and_then(|candidate| {
                                    self.views.get(candidate.position).and_then(|view| {
                                        if let TraceCandidateBody::Cgroup(registration) =
                                            &candidate.body
                                        {
                                            Some((
                                                id,
                                                proof.cgroup_status(registration, view, work),
                                            ))
                                        } else {
                                            None
                                        }
                                    })
                                })
                            });
                            match demand {
                                Some((id, Ok(status))) if status.needs_health => session
                                    .refresh_health(
                                        &mut work.cgroup_reader(status.deadline, Some(id)),
                                    ),
                                Some((_, Err(TraceWorkError::Deferred))) => {
                                    Err(TraceWorkError::Deferred)
                                }
                                _ => Ok(()),
                            }
                        } else {
                            session.refresh_health(work)
                        };
                        match result {
                            Err(TraceWorkError::Deferred) => {
                                progress.deferred += 1;
                                break;
                            }
                            _ => {
                                self.trace_needs_health = false;
                                self.trace_health_seed = None;
                            }
                        }
                    }
                    self.advance_trace_phase();
                }
                TracePhase::Settlement => {
                    if self.trace_phase_visits >= 8 {
                        self.advance_trace_phase();
                        continue;
                    }
                    let Some(id) = self.next_trace_seed(self.trace_settle_cursor) else {
                        self.trace_settle_cursor = None;
                        self.advance_trace_phase();
                        continue;
                    };
                    if work.visit(proof).is_err() {
                        progress.deferred += 1;
                        break;
                    }
                    progress.visited += 1;
                    let candidate = &self.trace_seeds[&id];
                    let result = self
                        .views
                        .get(candidate.position)
                        .ok_or(TraceWorkError::Unknown(TraceProofUnknown::TargetGone))
                        .and_then(|view| match &candidate.body {
                            TraceCandidateBody::PidSystem(seed) => {
                                proof.seed_status(seed, view)?;
                                proof.ready_to_transfer(seed).map_err(Into::into)
                            }
                            TraceCandidateBody::Cgroup(registration) => proof
                                .cgroup_status(registration, view, work)
                                .map(|status| status.ready_to_transfer),
                            TraceCandidateBody::Accepted(_) => Ok(false),
                        });
                    match result {
                        Ok(true) => {
                            let candidate = self
                                .trace_seeds
                                .remove(&id)
                                .expect("visited retained candidate");
                            let position = candidate.position;
                            match candidate.body {
                                TraceCandidateBody::PidSystem(seed) => {
                                    if self.trace_by_view.get(&seed.view_id()) == Some(&id) {
                                        self.trace_by_view.remove(&seed.view_id());
                                    }
                                    if let Ok(verified) =
                                        proof.verified(seed, &self.views[position])
                                    {
                                        progress.transferred += 1;
                                        accept(verified);
                                    }
                                }
                                TraceCandidateBody::Cgroup(registration) => {
                                    match proof.verify_cgroup(
                                        registration,
                                        &self.views[position],
                                        work,
                                    ) {
                                        Ok((verified, interest)) => {
                                            self.trace_seeds.insert(
                                                id,
                                                TraceCandidate {
                                                    body: TraceCandidateBody::Accepted(interest),
                                                    position,
                                                },
                                            );
                                            progress.transferred += 1;
                                            accept(verified);
                                        }
                                        Err((mut registration, error)) => {
                                            if let TraceWorkError::Unknown(reason) = error {
                                                proof.park_cgroup(&mut registration, reason);
                                            }
                                            self.trace_seeds.insert(
                                                id,
                                                TraceCandidate {
                                                    body: TraceCandidateBody::Cgroup(registration),
                                                    position,
                                                },
                                            );
                                        }
                                    }
                                }
                                TraceCandidateBody::Accepted(_) => {
                                    unreachable!("accepted aliases cannot transfer")
                                }
                            }
                        }
                        Err(TraceWorkError::Deferred) => {
                            progress.deferred += 1;
                            break;
                        }
                        Err(TraceWorkError::Unknown(_)) => self.drop_trace_seed(id),
                        Ok(false) => {}
                    }
                    self.trace_settle_cursor = Some(id);
                    self.trace_phase_visits += 1;
                }
                TracePhase::Seeding => {
                    if work.terminal() || self.views.is_empty() || self.trace_phase_visits >= 8 {
                        self.advance_trace_phase();
                        break;
                    }
                    if work.visit(proof).is_err() {
                        progress.deferred += 1;
                        break;
                    }
                    progress.visited += 1;
                    let (position, provider) = match self.next_trace_view(proof, work) {
                        Ok(Some(selection)) => selection,
                        Err(_) => {
                            progress.deferred += 1;
                            break;
                        }
                        Ok(None) => {
                            self.advance_trace_phase();
                            break;
                        }
                    };
                    let view = &self.views[position];
                    let eligible = if proof.is_cgroup() {
                        self.trace_by_view
                            .get(&view.id())
                            .and_then(|id| self.trace_seeds.get(id))
                            .is_none_or(|candidate| match &candidate.body {
                                TraceCandidateBody::Accepted(interest) => proof
                                    .cgroup_interest_status(interest, view)
                                    .unwrap_or(false),
                                _ => false,
                            })
                    } else {
                        !self.trace_by_view.contains_key(&view.id()) && proof.can_seed(view).is_ok()
                    };
                    if eligible && !proof.is_cgroup() && !proof.has_baseline() {
                        // The baseline read retains this eligible view for its
                        // capacity recheck; no sample attempt has begun yet.
                        self.trace_phase = TracePhase::Health;
                        self.trace_phase_visits = 0;
                        progress.deferred += 1;
                        break;
                    }
                    // Charge the fair slot before a sample can overrun. Partial
                    // samples roll back; this view is retried on a later pass.
                    let prior_provider_cursor = self.trace_provider_cursor;
                    if provider {
                        self.trace_provider_cursor = Some(view.id());
                    } else {
                        self.trace_view_cursor = (position + 1) % self.views.len();
                    }
                    self.trace_provider_turn = !provider;
                    self.trace_phase_visits += 1;
                    if eligible {
                        let result = if proof.is_cgroup() {
                            proof
                                .register_cgroup(view, work)
                                .map(TraceCandidateBody::Cgroup)
                        } else {
                            session
                                .sample(view, work)
                                .map(TraceCandidateBody::PidSystem)
                        };
                        match result {
                            Ok(body) => {
                                let id = body.id();
                                self.trace_by_view.insert(view.id(), id);
                                self.trace_seeds
                                    .insert(id, TraceCandidate { body, position });
                                progress.seeded += 1;
                            }
                            Err(TraceWorkError::Deferred) => {
                                if matches!(self.scope, Scope::System)
                                    && !proof.is_cgroup()
                                    && work.check(proof).is_ok()
                                    && work
                                        .state
                                        .as_ref()
                                        .and_then(|state| state.lock().ok())
                                        .is_some_and(|state| state.reads == 0)
                                {
                                    // Retry only read-credit shortfalls with a
                                    // fresh ordinary ticket. Time/stop/unknown
                                    // failures keep their fair advancement.
                                    if provider {
                                        self.trace_provider_cursor = prior_provider_cursor;
                                    } else {
                                        self.trace_view_cursor = position;
                                    }
                                    self.trace_provider_turn = provider;
                                }
                                if self.trace_phase_visits as usize >= self.views.len()
                                    || self.trace_phase_visits >= 8
                                {
                                    self.advance_trace_phase();
                                }
                                progress.deferred += 1;
                                break;
                            }
                            Err(TraceWorkError::Unknown(_)) => {}
                        }
                    }
                    // One complete bounded view pass need not revisit a short list.
                    if self.trace_phase_visits as usize >= self.views.len() {
                        self.advance_trace_phase();
                        break;
                    }
                }
            }
        }
        progress
    }

    pub(crate) fn begin_trace_terminal_work(
        &mut self,
        remaining: std::time::Duration,
    ) -> TraceWorkTicket {
        self.note_graph_inputs_mutated();
        if let Some(ticket) = &self.trace_terminal {
            return ticket.clone();
        }
        let mut ticket = TraceWorkTicket::default();
        if let Some(proof) = &self.trace_owner
            && let Some(now) = proof.now()
            && let Ok(ns) = u64::try_from(remaining.as_nanos())
            && let Some(stop) = now.checked_add(ns)
            && let Some(end) = now.checked_add(5_000_000)
        {
            ticket = TraceWorkTicket::new(
                proof.clone(),
                now,
                stop.min(end),
                true,
                self.cancel_flag.clone(),
            );
        }
        self.trace_terminal = Some(ticket.clone());
        ticket
    }
}
