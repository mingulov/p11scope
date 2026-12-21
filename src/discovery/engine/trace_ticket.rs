//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// Constructors remain inside this scheduling owner; copies share allowance.
#[derive(Clone, Default)]
pub(crate) struct TraceWorkTicket {
    pub(super) state: Option<std::sync::Arc<std::sync::Mutex<TraceWorkState>>>,
    pub(super) cgroup_deadline: Option<u64>,
    pub(super) cgroup_pending: Option<SeedId>,
}
impl TraceWorkTicket {
    pub(super) fn new(
        proof: ProofSession,
        start: u64,
        deadline: u64,
        terminal: bool,
        cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        Self {
            cgroup_deadline: None,
            cgroup_pending: None,
            state: Some(std::sync::Arc::new(std::sync::Mutex::new(TraceWorkState {
                proof,
                deadline,
                last_clock: start,
                visits: 32,
                reads: TRACE_TICKET_READ_ALLOWANCE,
                health_attempted: false,
                closed: None,
                terminal,
                cancel,
            }))),
        }
    }
    pub(super) fn same_allocation(&self, other: &Self) -> bool {
        match (&self.state, &other.state) {
            (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
            _ => false,
        }
    }
    pub(crate) fn check(&self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        if let Some(deadline) = self.cgroup_deadline {
            self.cgroup_check(proof, deadline)?;
            if let Some(id) = self.cgroup_pending {
                proof.cgroup_read_status(id)?;
            }
            return Ok(());
        }
        self.checked(proof, None)
            .map(|_| ())
            .map_err(|_| TraceWorkError::Deferred)
    }
    pub(super) fn checked(
        &self,
        proof: &ProofSession,
        candidate_deadline: Option<u64>,
    ) -> Result<u64, CgroupWorkRefusal> {
        use CgroupWorkRefusal::{BudgetDeferred, Refused};
        let mut state = self
            .state
            .as_ref()
            .ok_or(Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| Refused(TraceProofUnknown::Unreadable))?;
        if !state.proof.same_allocation(proof) {
            return Err(Refused(TraceProofUnknown::DomainMismatch));
        }
        if state
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        {
            state.closed = Some(Refused(TraceProofUnknown::TargetGone));
        }
        if let Some(reason @ Refused(_)) = state.closed {
            return Err(reason);
        }
        let Some(now) = (if candidate_deadline.is_some() && proof.is_cgroup() {
            proof.cgroup_now()
        } else {
            proof.now()
        }) else {
            state.closed = Some(Refused(TraceProofUnknown::Unreadable));
            return Err(Refused(TraceProofUnknown::Unreadable));
        };
        if now < state.last_clock {
            state.closed = Some(Refused(TraceProofUnknown::Unreadable));
            return Err(Refused(TraceProofUnknown::Unreadable));
        }
        // Even an expired observation constrains the next clock. Otherwise a
        // later regression could keep a budget-closed ticket retryable.
        state.last_clock = now;
        if candidate_deadline.is_some_and(|deadline| now >= deadline) {
            return Err(Refused(TraceProofUnknown::AfterEvent));
        }
        if state.closed.is_some() || now >= state.deadline {
            state.closed = Some(BudgetDeferred);
            return Err(BudgetDeferred);
        }
        Ok(now)
    }
    pub(crate) fn cgroup_check(
        &self,
        proof: &ProofSession,
        candidate_deadline: u64,
    ) -> Result<u64, CgroupWorkRefusal> {
        self.checked(proof, Some(candidate_deadline))
    }
    pub(crate) fn external_read(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        if let Some(deadline) = self.cgroup_deadline {
            return self
                .cgroup_external_read(proof, deadline)
                .map(|_| ())
                .map_err(Into::into);
        }
        self.external_read_checked(proof)
            .map_err(|_| TraceWorkError::Deferred)
    }
    pub(crate) fn cgroup_reader(&self, deadline: u64, pending: Option<SeedId>) -> Self {
        Self {
            state: self.state.clone(),
            cgroup_deadline: Some(deadline),
            cgroup_pending: pending,
        }
    }
    pub(crate) fn cgroup_external_read(
        &mut self,
        proof: &ProofSession,
        deadline: u64,
    ) -> Result<u64, CgroupWorkRefusal> {
        let now = self.cgroup_check(proof, deadline)?;
        if let Some(id) = self.cgroup_pending {
            proof
                .cgroup_read_status(id)
                .map_err(CgroupWorkRefusal::Refused)?;
        }
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.reads == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.reads -= 1;
        Ok(now)
    }
    pub(super) fn external_read_checked(
        &mut self,
        proof: &ProofSession,
    ) -> Result<(), CgroupWorkRefusal> {
        self.checked(proof, None)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.reads == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.reads -= 1;
        Ok(())
    }
    pub(crate) fn claim_health(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        self.check(proof)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(TraceWorkError::Deferred)?
            .lock()
            .map_err(|_| TraceWorkError::Deferred)?;
        if state.health_attempted {
            return Err(TraceWorkError::Deferred);
        }
        state.health_attempted = true;
        Ok(())
    }
    pub(super) fn health_attempted(&self) -> bool {
        self.state
            .as_ref()
            .and_then(|s| s.lock().ok())
            .is_none_or(|s| s.health_attempted)
    }
    pub(super) fn visit(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        self.visit_checked(proof)
            .map_err(|_| TraceWorkError::Deferred)
    }
    pub(super) fn visit_checked(&mut self, proof: &ProofSession) -> Result<(), CgroupWorkRefusal> {
        self.checked(proof, None)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.visits == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.visits -= 1;
        Ok(())
    }
    pub(crate) fn terminal(&self) -> bool {
        self.state
            .as_ref()
            .and_then(|s| s.lock().ok())
            .is_some_and(|s| s.terminal)
    }
    pub(super) fn close(&self) {
        if let Some(state) = &self.state
            && let Ok(mut state) = state.lock()
        {
            state.closed = Some(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable));
        }
    }
    #[cfg(test)]
    pub(crate) fn test_new(proof: ProofSession, start: u64, deadline: u64) -> Self {
        Self::new(proof, start, deadline, false, None)
    }
}
#[derive(Clone, Copy)]
pub(super) enum TracePhase {
    Arming,
    Health,
    Settlement,
    Seeding,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogKind {
    Allocated,
    Released,
    Evicted,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewLogEntry {
    pub(crate) ordinal: usize,
    pub(crate) kind: ViewLogKind,
    pub(crate) view: ProcessViewId,
    pub(crate) pid: Option<u32>,
    pub(crate) owner: ViewLogOwner,
    pub(crate) armed: ViewLogArmed,
}

/// Test-only one-shot side effect run at authority re-proof entry.
#[cfg(test)]
pub(super) type AuthorityEnteredEffect = Box<dyn FnOnce(&mut Engine)>;
