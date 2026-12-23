//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TraceWorkError {
    Deferred,
    Unknown(TraceProofUnknown),
}

impl From<TraceProofUnknown> for TraceWorkError {
    fn from(reason: TraceProofUnknown) -> Self {
        Self::Unknown(reason)
    }
}

pub(crate) struct VerifiedTraceSeed {
    pub(super) seed: TraceSeed,
    pub(super) key: ProcessKey,
}

impl VerifiedTraceSeed {
    pub(crate) fn key(&self) -> ProcessKey {
        self.key
    }
    pub(crate) fn path(&self) -> &str {
        self.seed.identity.path.as_deref().unwrap_or("")
    }
    pub(crate) fn eligible_after_ns(&self) -> u64 {
        self.seed
            .sample_completed
            .max(self.seed.entry.authority.coverage.started_ns)
    }
    pub(crate) fn identity(&self) -> &ExeIdentity {
        &self.seed.identity
    }
    /// The same receipt as if its sample had read another file.
    #[cfg(test)]
    pub(crate) fn of_another_file_for_test(mut self) -> Self {
        self.seed.identity.ino += 1;
        self
    }
}

#[derive(Default, Debug)]
pub(crate) struct TraceServiceProgress {
    pub(crate) visited: u32,
    pub(crate) seeded: u32,
    pub(crate) transferred: u32,
    pub(crate) deferred: u32,
}

/// Production Session only; private scripted I/O feeds the same decisions in tests.
pub(crate) trait TraceIo {
    fn proof(&self) -> Option<&ProofSession>;
    fn cookie(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError>;
    fn refresh_health(&self, work: &mut TraceWorkTicket) -> Result<(), TraceWorkError>;
    fn sample(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<TraceSeed, TraceWorkError>;
    fn sample_cgroup(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError>;
    fn confirm_cgroup(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError>;
}

impl TraceIo for Session {
    fn proof(&self) -> Option<&ProofSession> {
        self.trace_proof()
    }
    fn cookie(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        self.trace_cookie(pin, work)
    }
    fn refresh_health(&self, work: &mut TraceWorkTicket) -> Result<(), TraceWorkError> {
        self.refresh_trace_health(work)
    }
    fn sample(
        &self,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<TraceSeed, TraceWorkError> {
        let proof = self.trace_proof().ok_or(TraceProofUnknown::Unreadable)?;
        proof.sample_from(view, work, &mut OsSample { view })
    }
    fn sample_cgroup(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        let proof = self.trace_proof().ok_or(TraceProofUnknown::Unreadable)?;
        proof.sample_cgroup_from(
            candidate,
            view,
            work,
            &mut OsSample { view },
            || {
                self.instance_maps()
                    .cookie(
                        view.retained_pin()
                            .pidfd()
                            .map_err(|_| TraceProofUnknown::Unreadable)?,
                    )
                    .map_err(|_| TraceProofUnknown::Unreadable)
            },
            |work| self.refresh_trace_health(work),
        )
    }
    fn confirm_cgroup(
        &self,
        candidate: &mut CgroupCandidate,
        view: &crate::process::ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        let proof = self.trace_proof().ok_or(TraceProofUnknown::Unreadable)?;
        proof.confirm_cgroup_from(candidate, view, work, || {
            self.instance_maps()
                .cookie(
                    view.retained_pin()
                        .pidfd()
                        .map_err(|_| TraceProofUnknown::Unreadable)?,
                )
                .map_err(|_| TraceProofUnknown::Unreadable)
        })
    }
}
