//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct TraceState {
        trace_seeds: BTreeMap<SeedId, TraceCandidate>,
        trace_by_view: BTreeMap<ProcessViewId, SeedId>,
        trace_owner: Option<ProofSession>,
        trace_active: Option<TraceWorkTicket>,
        /// Inherited frame limit; only with_live_frame activates ordinary deferral.
        trace_frame_deadline_ns: Option<u64>,
        trace_terminal: Option<TraceWorkTicket>,
        trace_phase: TracePhase,
        trace_phase_visits: u32,
        trace_arm_cursor: Option<SeedId>,
        trace_settle_cursor: Option<SeedId>,
        trace_view_cursor: usize,
        trace_provider_views: BTreeMap<ProcessViewId, ViewAdmission>,
        trace_provider_cursor: Option<ProcessViewId>,
        trace_provider_turn: bool,
        trace_needs_health: bool,
        trace_health_seed: Option<SeedId>,
    }
}

impl TraceState {
    /// A trace work ticket is being served.
    pub(in crate::discovery::engine) fn is_active(&self) -> bool {
        self.trace_active.is_some()
    }

    /// The frame limit the active ticket inherited, if any.
    pub(in crate::discovery::engine) fn frame_deadline(&self) -> Option<u64> {
        self.trace_frame_deadline_ns
    }

    /// A scan of `view` ended: with a module of its own the view becomes a
    /// provider view under this admission, without one it stops being one.
    pub(in crate::discovery::engine) fn note_provider_scan(
        &mut self,
        view: ProcessViewId,
        provider: Option<ViewAdmission>,
    ) {
        match provider {
            Some(admission) => {
                self.trace_provider_views.insert(view, admission);
            }
            None => {
                self.trace_provider_views.remove(&view);
            }
        }
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            trace_seeds: BTreeMap::new(),
            trace_by_view: BTreeMap::new(),
            trace_owner: None,
            trace_active: None,
            trace_frame_deadline_ns: None,
            trace_terminal: None,
            trace_phase: TracePhase::Arming,
            trace_phase_visits: 0,
            trace_arm_cursor: None,
            trace_settle_cursor: None,
            trace_view_cursor: 0,
            trace_provider_views: BTreeMap::new(),
            trace_provider_cursor: None,
            trace_provider_turn: true,
            trace_needs_health: false,
            trace_health_seed: None,
        }
    }
}

impl Engine {
    /// The view was released: its cgroup registration and seed go with it.
    pub(in crate::discovery::engine) fn release_trace_seed(&mut self, id: ProcessViewId) {
        if let Some(seed) = self.trace.trace_by_view.get(&id).copied() {
            if let Some(proof) = &self.trace.trace_owner
                && let Some(candidate) = self.trace.trace_seeds.get(&seed)
                && let TraceCandidateBody::Cgroup(registration) = &candidate.body
            {
                proof.cancel_cgroup_view(registration);
            }
            self.drop_trace_seed(seed);
        }
    }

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
            .trace
            .trace_owner
            .as_ref()
            .is_some_and(|owner| !owner.same_allocation(&proof))
        {
            return run(self, session, &mut TraceWorkTicket::default());
        }
        if let Some(active) = &self.trace.trace_active {
            return run(self, session, &mut active.clone());
        }
        self.trace.trace_owner = Some(proof.clone());
        let prior_deadline = self.trace.trace_frame_deadline_ns;
        let mut work = TraceWorkTicket::default();
        if let Some(start) = proof.now()
            && let Some(frame) = start.checked_add(self.frame.work_budget_ns())
            && let Some(proof_end) = start.checked_add(5_000_000)
        {
            let frame = prior_deadline.map_or(frame, |prior| prior.min(frame));
            let frame = self
                .frame
                .deadline()
                .map_or(frame, |prior| prior.min(frame));
            self.trace.trace_frame_deadline_ns = Some(frame);
            work = TraceWorkTicket::new(
                proof.clone(),
                start,
                frame.min(proof_end),
                false,
                self.inputs.cancel_flag().cloned(),
            );
        } else {
            proof.invalidate_cgroup_work();
        }
        self.trace.trace_active = Some(work.clone());
        let result = run(self, session, &mut work);
        work.close();
        self.trace.trace_active = None;
        self.trace.trace_frame_deadline_ns = prior_deadline;
        result
    }

    pub(super) fn drop_trace_seed(&mut self, id: SeedId) {
        if let Some(candidate) = self.trace.trace_seeds.remove(&id) {
            if self.trace.trace_by_view.get(&candidate.body.view_id()) == Some(&id) {
                self.trace.trace_by_view.remove(&candidate.body.view_id());
            }
            // No ledger guard is held while dropping the sole reservation.
            drop(candidate);
        }
    }

    pub(super) fn next_trace_seed(&self, cursor: Option<SeedId>) -> Option<SeedId> {
        use std::ops::Bound::{Excluded, Unbounded};
        match cursor {
            Some(id) => self
                .trace
                .trace_seeds
                .range((Excluded(id), Unbounded))
                .next()
                .map(|(id, _)| *id),
            None => self.trace.trace_seeds.keys().next().copied(),
        }
    }

    pub(super) fn trace_provider_associated(&self, view: &ProcessView) -> bool {
        self.trace
            .trace_provider_views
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
        if self.view_table.views().is_empty() {
            return Ok(None);
        }
        if !matches!(self.inputs.scope(), Scope::System) || proof.is_cgroup() {
            return Ok(Some((
                self.trace.trace_view_cursor % self.view_table.views().len(),
                false,
            )));
        }
        if self.trace.trace_provider_turn {
            let mut cursor = self.trace.trace_provider_cursor;
            let mut remaining = self.trace.trace_provider_views.len();
            while remaining != 0 {
                work.check(proof)?;
                let next = cursor
                    .and_then(|id| {
                        self.trace
                            .trace_provider_views
                            .range((Excluded(id), Unbounded))
                            .next()
                            .map(|(id, _)| *id)
                    })
                    .or_else(|| {
                        self.trace
                            .trace_provider_views
                            .first_key_value()
                            .map(|(id, _)| *id)
                    });
                let Some(id) = next else { break };
                if let Some(position) = self.view_table.position(id)
                    && self.trace_provider_associated(&self.view_table.views()[position])
                {
                    work.check(proof)?;
                    return Ok(Some((position, true)));
                }
                // A stale/reused ID or vanished association is only a discarded
                // hint. Pruning progresses even if this ticket later expires.
                self.trace.trace_provider_views.remove(&id);
                cursor = Some(id);
                remaining -= 1;
            }
        }
        work.check(proof)?;
        Ok(Some((
            self.trace.trace_view_cursor % self.view_table.views().len(),
            false,
        )))
    }

    pub(super) fn advance_trace_phase(&mut self) {
        self.trace.trace_phase = match self.trace.trace_phase {
            TracePhase::Arming => TracePhase::Health,
            TracePhase::Health => TracePhase::Settlement,
            TracePhase::Settlement => TracePhase::Seeding,
            TracePhase::Seeding => TracePhase::Arming,
        };
        self.trace.trace_phase_visits = 0;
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
            .trace
            .trace_active
            .as_ref()
            .is_some_and(|active| active.same_allocation(work))
            || self
                .trace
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
            match self.trace.trace_phase {
                TracePhase::Arming => {
                    if self.trace.trace_phase_visits >= 8 {
                        self.advance_trace_phase();
                        continue;
                    }
                    let Some(id) = self.next_trace_seed(self.trace.trace_arm_cursor) else {
                        self.trace.trace_arm_cursor = None;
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
                    self.trace.trace_arm_cursor = Some(id);
                    self.trace.trace_phase_visits += 1;
                    let candidate = self
                        .trace
                        .trace_seeds
                        .get_mut(&id)
                        .expect("visited candidate");
                    let result = match &mut candidate.body {
                        TraceCandidateBody::Cgroup(registration) => self
                            .view_table
                            .views()
                            .get(candidate.position)
                            .ok_or(TraceWorkError::Unknown(TraceProofUnknown::TargetGone))
                            .and_then(|view| {
                                let status = proof.cgroup_status(registration, view, work)?;
                                self.trace.trace_needs_health |= status.needs_health;
                                if status.needs_health {
                                    self.trace.trace_health_seed = Some(id);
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
                            .view_table
                            .views()
                            .get(candidate.position)
                            .ok_or(TraceProofUnknown::TargetGone)
                            .and_then(|view| proof.cgroup_interest_status(interest, view))
                            .map(|_| ())
                            .map_err(Into::into),
                        TraceCandidateBody::PidSystem(seed) => {
                            let status = self
                                .view_table
                                .views()
                                .get(candidate.position)
                                .ok_or(TraceProofUnknown::TargetGone)
                                .and_then(|view| proof.seed_status(seed, view));
                            match status {
                                Ok((true, _)) => {
                                    let view = &self.view_table.views()[candidate.position];
                                    session
                                        .cookie(view.retained_pin(), work)
                                        .and_then(|cookie| {
                                            proof.confirm(seed, view, cookie).map_err(Into::into)
                                        })
                                }
                                Ok((false, needs_health)) => {
                                    self.trace.trace_needs_health |= needs_health;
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
                            let redirect = self.trace.trace_seeds.get(&id).and_then(|candidate| {
                                if let TraceCandidateBody::Cgroup(registration) = &candidate.body {
                                    self.view_table.views().get(candidate.position).and_then(
                                        |view| {
                                            proof
                                                .redirect_cgroup(registration, view)
                                                .map(|interest| (interest, candidate.position))
                                        },
                                    )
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
                                self.trace.trace_by_view.insert(body.view_id(), target);
                                self.trace
                                    .trace_seeds
                                    .insert(target, TraceCandidate { body, position });
                                continue;
                            }
                            if let Some(candidate) = self.trace.trace_seeds.get_mut(&id)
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
                            if let Some(candidate) = self.trace.trace_seeds.get(&id)
                                && let Some(view) = self.view_table.views().get(candidate.position)
                            {
                                match &candidate.body {
                                    TraceCandidateBody::PidSystem(seed) => {
                                        if let Ok((_, needs)) = proof.seed_status(seed, view) {
                                            self.trace.trace_needs_health |= needs;
                                        }
                                    }
                                    TraceCandidateBody::Cgroup(registration) => {
                                        if let Ok(status) =
                                            proof.cgroup_status(registration, view, work)
                                        {
                                            self.trace.trace_needs_health |= status.needs_health;
                                            if status.needs_health {
                                                self.trace.trace_health_seed = Some(id);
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
                        && !self.view_table.views().is_empty()
                    {
                        if work.visit(proof).is_err() {
                            progress.deferred += 1;
                            break;
                        }
                        progress.visited += 1;
                        let selection = self.next_trace_view(proof, work);
                        match selection {
                            Ok(Some((position, _))) => {
                                baseline_needed =
                                    proof.can_seed(&self.view_table.views()[position]).is_ok();
                            }
                            Err(_) => {
                                progress.deferred += 1;
                                break;
                            }
                            Ok(None) => {}
                        }
                    }
                    if (self.trace.trace_needs_health || baseline_needed)
                        && !work.health_attempted()
                    {
                        let result = if proof.is_cgroup() {
                            if work.visit(proof).is_err() {
                                progress.deferred += 1;
                                break;
                            }
                            progress.visited += 1;
                            // A saved demand is only a cursor into charged state.
                            // Revalidate it before any shared health syscall.
                            let demand = self.trace.trace_health_seed.and_then(|id| {
                                self.trace.trace_seeds.get(&id).and_then(|candidate| {
                                    self.view_table.views().get(candidate.position).and_then(
                                        |view| {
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
                                        },
                                    )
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
                                self.trace.trace_needs_health = false;
                                self.trace.trace_health_seed = None;
                            }
                        }
                    }
                    self.advance_trace_phase();
                }
                TracePhase::Settlement => {
                    if self.trace.trace_phase_visits >= 8 {
                        self.advance_trace_phase();
                        continue;
                    }
                    let Some(id) = self.next_trace_seed(self.trace.trace_settle_cursor) else {
                        self.trace.trace_settle_cursor = None;
                        self.advance_trace_phase();
                        continue;
                    };
                    if work.visit(proof).is_err() {
                        progress.deferred += 1;
                        break;
                    }
                    progress.visited += 1;
                    let candidate = &self.trace.trace_seeds[&id];
                    let result = self
                        .view_table
                        .views()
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
                                .trace
                                .trace_seeds
                                .remove(&id)
                                .expect("visited retained candidate");
                            let position = candidate.position;
                            match candidate.body {
                                TraceCandidateBody::PidSystem(seed) => {
                                    if self.trace.trace_by_view.get(&seed.view_id()) == Some(&id) {
                                        self.trace.trace_by_view.remove(&seed.view_id());
                                    }
                                    if let Ok(verified) =
                                        proof.verified(seed, &self.view_table.views()[position])
                                    {
                                        progress.transferred += 1;
                                        accept(verified);
                                    }
                                }
                                TraceCandidateBody::Cgroup(registration) => {
                                    match proof.verify_cgroup(
                                        registration,
                                        &self.view_table.views()[position],
                                        work,
                                    ) {
                                        Ok((verified, interest)) => {
                                            self.trace.trace_seeds.insert(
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
                                            self.trace.trace_seeds.insert(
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
                    self.trace.trace_settle_cursor = Some(id);
                    self.trace.trace_phase_visits += 1;
                }
                TracePhase::Seeding => {
                    if work.terminal()
                        || self.view_table.views().is_empty()
                        || self.trace.trace_phase_visits >= 8
                    {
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
                    let view = &self.view_table.views()[position];
                    let eligible = if proof.is_cgroup() {
                        self.trace
                            .trace_by_view
                            .get(&view.id())
                            .and_then(|id| self.trace.trace_seeds.get(id))
                            .is_none_or(|candidate| match &candidate.body {
                                TraceCandidateBody::Accepted(interest) => proof
                                    .cgroup_interest_status(interest, view)
                                    .unwrap_or(false),
                                _ => false,
                            })
                    } else {
                        !self.trace.trace_by_view.contains_key(&view.id())
                            && proof.can_seed(view).is_ok()
                    };
                    if eligible && !proof.is_cgroup() && !proof.has_baseline() {
                        // The baseline read retains this eligible view for its
                        // capacity recheck; no sample attempt has begun yet.
                        self.trace.trace_phase = TracePhase::Health;
                        self.trace.trace_phase_visits = 0;
                        progress.deferred += 1;
                        break;
                    }
                    // Charge the fair slot before a sample can overrun. Partial
                    // samples roll back; this view is retried on a later pass.
                    let prior_provider_cursor = self.trace.trace_provider_cursor;
                    if provider {
                        self.trace.trace_provider_cursor = Some(view.id());
                    } else {
                        self.trace.trace_view_cursor =
                            (position + 1) % self.view_table.views().len();
                    }
                    self.trace.trace_provider_turn = !provider;
                    self.trace.trace_phase_visits += 1;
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
                                self.trace.trace_by_view.insert(view.id(), id);
                                self.trace
                                    .trace_seeds
                                    .insert(id, TraceCandidate { body, position });
                                progress.seeded += 1;
                            }
                            Err(TraceWorkError::Deferred) => {
                                if matches!(self.inputs.scope(), Scope::System)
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
                                        self.trace.trace_provider_cursor = prior_provider_cursor;
                                    } else {
                                        self.trace.trace_view_cursor = position;
                                    }
                                    self.trace.trace_provider_turn = provider;
                                }
                                if self.trace.trace_phase_visits as usize
                                    >= self.view_table.views().len()
                                    || self.trace.trace_phase_visits >= 8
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
                    if self.trace.trace_phase_visits as usize >= self.view_table.views().len() {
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
        if let Some(ticket) = &self.trace.trace_terminal {
            return ticket.clone();
        }
        let mut ticket = TraceWorkTicket::default();
        if let Some(proof) = &self.trace.trace_owner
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
                self.inputs.cancel_flag().cloned(),
            );
        }
        self.trace.trace_terminal = Some(ticket.clone());
        ticket
    }
}

pub(super) struct TraceCandidate {
    pub(super) body: TraceCandidateBody,
    pub(super) position: usize,
}

/// Whether a count-only seed names a proxy closure array awaiting
/// publication: deliberately unadmitted (0 published tables), so the
/// seed can hook nothing. Skipping such a seed is benign — the closure
/// gap already discloses the non-coverage — while failing the batch
/// over it would kill pause protection for the whole capture (a
/// short-lived tool then captures 0 calls). Anything else (admitted
/// providers, unknown objects, non-closure refusals) keeps the exact
/// owner requirement.
pub(super) fn seed_object_is_unadmitted_closure(
    plan: &plan::AttachPlan,
    seed: &CountOnlySeedWork,
) -> bool {
    !plan
        .modules
        .iter()
        .any(|module| module.object == seed.object)
        && plan.modules_skipped.iter().any(|skipped| {
            skipped.subject == seed.object_path
                && plan::is_closure_awaiting_publication(&skipped.reason)
        })
}

/// Whether a count-only seed with no plan owner is terminal for this
/// pause cycle. A module admitted only through tables it later publishes
/// has no plan owner until then, by construction: its gap is already named
/// in the candidate, and its export hooks still attach below, so a later
/// return can publish it. Its seed is terminal for this cycle, not
/// incomplete work. Keyed on the merge-time refusal kind and the exact
/// object — rewording the gap text cannot change this decision.
pub(super) fn seed_without_owner_is_terminal(
    candidate: &LiveCandidate,
    seed: &CountOnlySeedWork,
) -> bool {
    // Either source proves an awaiting-publication closure: the typed
    // refusal kind, or the skip record's own subject and reason.
    candidate.plan.object_awaits_publication(seed.object)
        || seed_object_is_unadmitted_closure(&candidate.plan, seed)
}

pub(super) fn export_abi(kind: u8) -> Option<HookAbi> {
    match kind {
        DISCOVERY_KIND_FUNCTION_LIST_RETURN => Some(HookAbi::FunctionList),
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => Some(HookAbi::InterfaceList),
        DISCOVERY_KIND_INTERFACE_RETURN => Some(HookAbi::Interface),
        _ => None,
    }
}

/// Attributes a heap/anonymous published table to the provider that
/// returned it. The table's own mapping names no file, so ownership is
/// resolved from the factory that published it plus the exact validated
/// entries: candidates are the scanned modules in this view exporting the
/// hook symbol, and the winner must also hold entry targets — except the
/// proxy shape, where the sole factory exporter owns a table pointing
/// elsewhere. Anything ambiguous refuses: attribution is exact or absent.
pub(super) fn resolve_heap_table_owner(
    hook: &str,
    view: ProcessViewId,
    entries: &[ScannedEntry],
    modules: &[ReconciledModule],
) -> Option<(ObjectKey, String)> {
    let exporters: Vec<&ScannedModule> = modules
        .iter()
        .map(|module| &module.scanned)
        .filter(|module| module.view == view && module.exports.iter().any(|name| name == hook))
        .collect();
    if exporters.is_empty() {
        return None;
    }
    let holders: Vec<&&ScannedModule> = exporters
        .iter()
        .filter(|module| entries.iter().any(|entry| module.has_in_own_file(entry)))
        .collect();
    #[expect(
        clippy::disallowed_fields,
        reason = "one program at two times: its own numbers are compared"
    )]
    if holders.len() == 1 {
        let winner = holders[0];
        return Some((winner.key, winner.path.clone()));
    }
    #[expect(
        clippy::disallowed_fields,
        reason = "one program at two times: its own numbers are compared"
    )]
    if holders.is_empty() && exporters.len() == 1 {
        let winner = exporters[0];
        return Some((winner.key, winner.path.clone()));
    }
    None
}

/// An independently known exporter ABI can be used when the process executable
/// cannot be opened. Table metadata and sparse contents never select a width.
pub(super) fn known_heap_table_layout(
    hook: &str,
    view: ProcessViewId,
    modules: &[ReconciledModule],
) -> Option<LinuxLayout> {
    let mut abis = BTreeSet::new();
    for module in modules.iter().map(|module| &module.scanned) {
        if module.view == view
            && module.exports.iter().any(|name| name == hook)
            && let Some(abi) = module.decoder_abi
        {
            abis.insert(abi);
        }
    }
    if let Some(abi) = abis.iter().next().filter(|_| abis.len() == 1) {
        return Some(target_layout(*abi));
    }
    None
}
