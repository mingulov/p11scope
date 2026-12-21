//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs

use super::*;

/// A session-bound nonowning alias. Never extends receipt or pidfd lifetime.
pub(crate) struct CgroupInterest {
    pub(super) authority: std::sync::Weak<Authority>,
    pub(super) id: SeedId,
    pub(super) view: ProcessViewId,
    pub(super) admission: ViewAdmission,
    pub(super) serial: u64,
}

impl CgroupInterest {
    pub(super) fn detach(&self) {
        let Some(authority) = self.authority.upgrade() else {
            return;
        };
        let mut ledger = authority.ledger.lock().unwrap_or_else(|e| e.into_inner());
        if ledger
            .accepted
            .get(&self.id)
            .is_some_and(|slot| slot.interest_serial == self.serial)
            && ledger
                .cgroup_views
                .get(&self.view)
                .is_some_and(|(id, admission)| {
                    *id == self.id && admission.same_allocation(&self.admission)
                })
        {
            ledger.cgroup_views.remove(&self.view);
            if let Some(accepted) = ledger.accepted.get(&self.id) {
                let pid = accepted.pid;
                if ledger.pids.get(&pid) == Some(&self.id) {
                    ledger.pids.remove(&pid);
                }
            }
        }
    }
}

impl Drop for CgroupInterest {
    fn drop(&mut self) {
        self.detach();
    }
}

#[derive(Default)]
pub(super) struct CgroupState {
    pub(super) first_start: Option<u64>,
    pub(super) completed: Option<u64>,
    pub(super) starts: u8,
    pub(super) second: Option<Witness>,
    pub(super) contradiction: Option<u64>,
    pub(super) parked: bool,
    pub(super) redundant: Option<SeedId>,
}

pub(crate) enum CgroupAction {
    Idle,
    Sample,
    Confirm,
    Parked,
}

pub(crate) struct CgroupStatus {
    pub(crate) action: CgroupAction,
    pub(crate) needs_health: bool,
    pub(crate) ready_to_transfer: bool,
    pub(crate) deadline: u64,
}

#[cfg(test)]
pub(crate) struct CgroupSnapshot {
    pub(crate) first_start: Option<u64>,
    pub(crate) completed: Option<u64>,
    pub(crate) starts: u8,
    pub(crate) upper: Option<u64>,
    pub(crate) contradiction: Option<u64>,
    pub(crate) arm: Option<u64>,
    pub(crate) parked: bool,
}

/// Unsampled, non-Clone owner. The original admission carries no descriptor,
/// and its one entry charge owns neither path bytes nor a second reservation.
pub(crate) struct CgroupCandidate {
    pub(super) view: ProcessViewId,
    pub(super) admission: ViewAdmission,
    pub(super) identity: Option<ExeIdentity>,
    pub(super) entry: EntryReservation,
}

impl CgroupCandidate {
    pub(crate) fn id(&self) -> SeedId {
        self.entry.id
    }
}

impl ProofSession {
    pub(crate) fn cgroup_now(&self) -> Option<u64> {
        let now = self.now()?;
        let prior = self
            .authority
            .cgroup_clock
            .fetch_max(now, std::sync::atomic::Ordering::Relaxed);
        (now >= prior).then_some(now)
    }

    pub(crate) fn invalidate_cgroup_work(&self) {
        if self.is_cgroup()
            && let Ok(mut ledger) = self.ledger()
        {
            ledger.advance_epoch();
        }
    }

    pub(crate) fn cgroup_read_status(&self, id: SeedId) -> Result<(), TraceProofUnknown> {
        let ledger = self.ledger()?;
        let slot = ledger
            .pending
            .get(&id)
            .ok_or(TraceProofUnknown::TargetGone)?;
        if let Some(reason) = ledger.slot_problem(slot) {
            return Err(reason);
        }
        let PendingTiming::Cgroup { view, state, .. } = &slot.timing else {
            return Err(TraceProofUnknown::DomainMismatch);
        };
        if state.parked
            || !ledger
                .cgroup_views
                .get(view)
                .is_some_and(|(seed, _)| *seed == id)
            || ledger.pids.get(&slot.pid) != Some(&id)
        {
            return Err(TraceProofUnknown::TargetGone);
        }
        Ok(())
    }

    pub(crate) fn is_cgroup(&self) -> bool {
        matches!(self.authority.coverage.scope, CoveredScope::Cgroup)
    }

    pub(crate) fn register_cgroup(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<CgroupCandidate, TraceWorkError> {
        if !self.is_cgroup() || work.terminal() {
            return Err(TraceProofUnknown::ProofPending.into());
        }
        if !self.authority.numbering_agrees {
            return Err(TraceProofUnknown::NamespaceMismatch.into());
        }
        // These are retained custody facts, with no exit, cookie or procfs read.
        view.retained_pin()
            .pidfd()
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        view.start_time().ok_or(TraceProofUnknown::Unreadable)?;
        let now = work.cgroup_check(self, u64::MAX)?;
        {
            let ledger = self.ledger()?;
            if let Some((id, admission)) = ledger.cgroup_views.get(&view.id()) {
                let accepted = ledger
                    .accepted
                    .get(id)
                    .ok_or(TraceProofUnknown::ProofPending)?;
                if !admission.same_allocation(&view.view_admission())
                    || !accepted.requested_after.is_some_and(|copy| now > copy)
                {
                    return Err(TraceProofUnknown::ProofPending.into());
                }
            }
        }
        let entry = self.reserve(0)?;
        // G is the fresh checked completion stamp after acquiring the sole charge.
        let registered_ns = work.cgroup_check(self, u64::MAX)?;
        let deadline = registered_ns
            .checked_add(CGROUP_REGISTRATION_LEASE_NS)
            .ok_or(TraceProofUnknown::Unreadable)?;
        if registered_ns < self.authority.coverage.started_ns {
            return Err(TraceProofUnknown::Unreadable.into());
        }
        let admission = view.view_admission();
        {
            let mut ledger = self.ledger()?;
            if ledger.exhausted || entry.epoch != ledger.loss_epoch {
                return Err(TraceProofUnknown::LifecycleLoss.into());
            }
            if ledger
                .pids
                .get(&view.pid())
                .is_some_and(|id| !ledger.accepted.contains_key(id))
            {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            let epoch = ledger.loss_epoch;
            ledger.pending.insert(
                entry.id,
                PendingSlot {
                    pid: view.pid(),
                    timing: PendingTiming::Cgroup {
                        registered_ns,
                        deadline,
                        view: view.id(),
                        state: CgroupState::default(),
                    },
                    epoch,
                    witness: None,
                    armed: None,
                    problem: None,
                },
            );
            ledger.pids.insert(view.pid(), entry.id);
            ledger
                .cgroup_views
                .insert(view.id(), (entry.id, admission.clone()));
        }
        Ok(CgroupCandidate {
            view: view.id(),
            admission,
            entry,
            identity: None,
        })
    }

    pub(crate) fn cgroup_registration_status(
        &self,
        candidate: &CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        if !self.owns(&candidate.entry)
            || view.id() != candidate.view
            || !view.view_admission().same_allocation(&candidate.admission)
        {
            return Err(TraceProofUnknown::TargetGone.into());
        }
        let deadline = {
            let ledger = self.ledger()?;
            let slot = ledger
                .pending
                .get(&candidate.id())
                .ok_or(TraceProofUnknown::NotSeeded)?;
            if let Some(reason) = ledger.slot_problem(slot) {
                return Err(reason.into());
            }
            let Some((id, admission)) = ledger.cgroup_views.get(&candidate.view) else {
                return Err(TraceProofUnknown::TargetGone.into());
            };
            if *id != candidate.id() || !admission.same_allocation(&candidate.admission) {
                return Err(TraceProofUnknown::TargetGone.into());
            }
            let PendingTiming::Cgroup { deadline, .. } = slot.timing else {
                return Err(TraceProofUnknown::DomainMismatch.into());
            };
            deadline
        };
        work.cgroup_check(self, deadline)?;
        Ok(())
    }

    pub(crate) fn cancel_cgroup_view(&self, candidate: &CgroupCandidate) {
        if !self.owns(&candidate.entry) {
            return;
        }
        // Recover poisoned metadata solely for cancellation/accounting. No proof
        // is minted through a poisoned authority, and no owner drops under lock.
        let mut ledger = self
            .authority
            .ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some((id, admission)) = ledger.cgroup_views.get(&candidate.view)
            && *id == candidate.id()
            && admission.same_allocation(&candidate.admission)
        {
            ledger.remove(candidate.id());
        }
    }

    pub(crate) fn cgroup_interest_status(
        &self,
        interest: &CgroupInterest,
        view: &crate::process::ProcessView,
    ) -> Result<bool, TraceProofUnknown> {
        if !std::sync::Weak::ptr_eq(&interest.authority, &Arc::downgrade(&self.authority))
            || interest.view != view.id()
            || !interest.admission.same_allocation(&view.view_admission())
        {
            return Err(TraceProofUnknown::TargetGone);
        }
        let ledger = self.ledger()?;
        if !ledger
            .accepted
            .get(&interest.id)
            .is_some_and(|slot| slot.interest_serial == interest.serial)
        {
            return Err(TraceProofUnknown::NotSeeded);
        }
        let Some((id, admission)) = ledger.cgroup_views.get(&interest.view) else {
            return Err(TraceProofUnknown::NotSeeded);
        };
        if *id != interest.id || !admission.same_allocation(&interest.admission) {
            return Err(TraceProofUnknown::NotSeeded);
        }
        Ok(ledger
            .accepted
            .get(id)
            .ok_or(TraceProofUnknown::NotSeeded)?
            .requested_after
            .is_some())
    }

    pub(crate) fn redirect_cgroup(
        &self,
        candidate: &CgroupCandidate,
        view: &crate::process::ProcessView,
    ) -> Option<CgroupInterest> {
        if !self.owns(&candidate.entry)
            || view.id() != candidate.view
            || !view.view_admission().same_allocation(&candidate.admission)
        {
            return None;
        }
        let mut ledger = self.ledger().ok()?;
        let slot = ledger.pending.get(&candidate.id())?;
        let PendingTiming::Cgroup { state, .. } = &slot.timing else {
            return None;
        };
        let id = state.redundant?;
        let accepted = ledger.accepted.get_mut(&id)?;
        let serial = accepted.interest_serial.checked_add(1)?;
        accepted.interest_serial = serial;
        accepted.pid = view.pid();
        accepted.view = candidate.view;
        accepted.admission = candidate.admission.clone();
        accepted.requested_after = None;
        ledger
            .cgroup_views
            .insert(candidate.view, (id, candidate.admission.clone()));
        ledger.pids.insert(view.pid(), id);
        Some(CgroupInterest {
            authority: Arc::downgrade(&self.authority),
            id,
            view: candidate.view,
            admission: candidate.admission.clone(),
            serial,
        })
    }

    pub(crate) fn cgroup_status(
        &self,
        candidate: &CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &TraceWorkTicket,
    ) -> Result<CgroupStatus, TraceWorkError> {
        // Custody and expiry always win; ordinary failures instead cool down in
        // the charged slot and cannot be re-created by busy CALL traffic.
        if !self.owns(&candidate.entry)
            || candidate.view != view.id()
            || !candidate.admission.same_allocation(&view.view_admission())
        {
            return Err(TraceProofUnknown::TargetGone.into());
        }
        let ledger = self.ledger()?;
        let slot = ledger
            .pending
            .get(&candidate.id())
            .ok_or(TraceProofUnknown::NotSeeded)?;
        let PendingTiming::Cgroup {
            deadline, state, ..
        } = &slot.timing
        else {
            return Err(TraceProofUnknown::DomainMismatch.into());
        };
        work.cgroup_check(self, *deadline)?;
        if state.redundant.is_some() {
            return Err(TraceProofUnknown::NotSeeded.into());
        }
        if !ledger
            .cgroup_views
            .get(&candidate.view)
            .is_some_and(|(id, admission)| {
                *id == candidate.id() && admission.same_allocation(&candidate.admission)
            })
        {
            return Err(TraceProofUnknown::TargetGone.into());
        }
        if slot.problem == Some(TraceProofUnknown::TargetGone) {
            return Err(TraceProofUnknown::TargetGone.into());
        }
        if state.parked || ledger.slot_problem(slot).is_some() {
            return Ok(CgroupStatus {
                action: CgroupAction::Parked,
                needs_health: false,
                ready_to_transfer: false,
                deadline: *deadline,
            });
        }
        let needs_health = slot
            .armed
            .is_some_and(|arm| !ledger.health.is_some_and(|(start, _)| start > arm));
        let ready_to_transfer = slot.armed.is_some_and(|arm| {
            ledger.health.is_some_and(|(start, _)| start > arm)
                && ledger.horizon.is_some_and(|start| start > arm)
        });
        Ok(CgroupStatus {
            action: if state.completed.is_none() && slot.witness.is_some() && !work.terminal() {
                CgroupAction::Sample
            } else if state.second.is_some() && slot.armed.is_none() {
                CgroupAction::Confirm
            } else {
                CgroupAction::Idle
            },
            needs_health,
            ready_to_transfer,
            deadline: *deadline,
        })
    }

    pub(crate) fn park_cgroup(&self, candidate: &mut CgroupCandidate, reason: TraceProofUnknown) {
        if !self.owns(&candidate.entry) {
            return;
        }
        candidate.identity = None;
        let _ = candidate.entry.shrink(0);
        if let Ok(mut ledger) = self.ledger()
            && let Some(slot) = ledger.pending.get_mut(&candidate.id())
            && let PendingTiming::Cgroup { state, .. } = &mut slot.timing
        {
            state.parked = true;
            slot.problem.get_or_insert(reason);
        }
    }

    pub(crate) fn verify_cgroup(
        &self,
        candidate: CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &TraceWorkTicket,
    ) -> Result<(VerifiedTraceSeed, CgroupInterest), (CgroupCandidate, TraceWorkError)> {
        let result = (|| {
            if !self
                .cgroup_status(&candidate, view, work)?
                .ready_to_transfer
            {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            let mut ledger = self.ledger()?;
            let slot = ledger
                .pending
                .get(&candidate.id())
                .ok_or(TraceProofUnknown::NotSeeded)?;
            if let Some(reason) = ledger.slot_problem(slot) {
                return Err(reason.into());
            }
            let PendingTiming::Cgroup {
                deadline, state, ..
            } = &slot.timing
            else {
                return Err(TraceProofUnknown::DomainMismatch.into());
            };
            work.cgroup_check(self, *deadline)?;
            let completed = state.completed.ok_or(TraceProofUnknown::ProofPending)?;
            let key = slot.witness.ok_or(TraceProofUnknown::ProofPending)?.key;
            let arm = slot.armed.ok_or(TraceProofUnknown::ProofPending)?;
            if state.parked
                || state
                    .contradiction
                    .is_some_and(|t| t <= state.second.unwrap().event_ns)
                || !ledger.health.is_some_and(|(start, _)| start > arm)
                || !ledger.horizon.is_some_and(|start| start > arm)
            {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            if ledger.accepted_keys.contains_key(&key) {
                return Err(TraceProofUnknown::ProofPending.into());
            }
            ledger.pending.remove(&candidate.id());
            ledger.accepted_keys.insert(key, candidate.id());
            ledger.accepted.insert(
                candidate.id(),
                AcceptedSlot {
                    pid: view.pid(),
                    view: candidate.view,
                    admission: candidate.admission.clone(),
                    key,
                    requested_after: None,
                    interest_serial: 1,
                },
            );
            Ok((completed, key))
        })();
        match result {
            Ok((completed, key)) => {
                let interest = CgroupInterest {
                    authority: Arc::downgrade(&self.authority),
                    id: candidate.id(),
                    view: candidate.view,
                    admission: candidate.admission.clone(),
                    serial: 1,
                };
                let seed = TraceSeed {
                    identity: candidate.identity.expect("complete cgroup path"),
                    view: candidate.view,
                    admission: candidate.admission,
                    sample_completed: completed,
                    entry: candidate.entry,
                };
                Ok((VerifiedTraceSeed { seed, key }, interest))
            }
            Err(error) => Err((candidate, error)),
        }
    }
}
