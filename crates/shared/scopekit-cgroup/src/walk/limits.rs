//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Walk limits, quotas, and the per-collection budget (stub).
//!
//! TODO(81-X6): when `scopekit-credit` joins the workspace, the work counter
//! inside [`CgroupWalkBudget`] becomes a `Credit` field (`try_units`,
//! verdicts identical); the multi-limit policy, typed incompletes and the
//! discovery slice stay here. The base of this lane has no credit crate, so
//! the budget is a local transcription of the in-app owner.

use super::control::CollectionControl;
use super::outcome::CollectionOutcome;

/// Private safety ceilings, not a qualified release workload envelope.
#[derive(Clone, Debug)]
pub struct CgroupWalkLimits {
    pub directories: usize,
    pub depth: usize,
    pub members: usize,
    pub file_bytes: usize,
    pub total_bytes: usize,
    pub path_bytes: usize,
    pub work_units: usize,
    pub open_fds: usize,
}

impl Default for CgroupWalkLimits {
    fn default() -> Self {
        Self {
            directories: 4096,
            depth: 64,
            members: 65536,
            file_bytes: 1 << 20,
            total_bytes: 8 << 20,
            path_bytes: 1 << 20,
            // The per-pass work allowance: a pass that does not fit
            // resumes next pass from its walk continuation and decode
            // cursors instead of restarting, so the allowance bounds
            // one pass, never whether a provider is ever found. The
            // cgroup pass window carries the same ceiling; the two
            // counters charge 1:1, so they must stay equal.
            work_units: 1 << 20,
            open_fds: 70,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CandidateQuota {
    pub candidates: usize,
    pub work_units: usize,
}

impl Default for CandidateQuota {
    fn default() -> Self {
        Self {
            candidates: 256,
            work_units: 1 << 16,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CgroupWork {
    pub directories: usize,
    pub members: usize,
    pub membership_bytes: usize,
    pub path_bytes: usize,
    pub units: usize,
    pub peak_open_fds: usize,
}

/// One transaction allowance for discovery, grouped begin/end samples, and
/// caller-charged sweep/scan/confirmation work. Sample answers reuse candidate
/// slots, but all grouping/output allocation and nonmatching parse work counts.
/// Begin each collection with next_candidates to account its live continuation.
pub struct CgroupWalkBudget {
    #[allow(dead_code)]
    limits: CgroupWalkLimits,
    pub used: CgroupWork,
}

impl CgroupWalkBudget {
    pub fn new(_limits: CgroupWalkLimits) -> Self {
        todo!("walk port lands with the implementation commit")
    }

    pub fn charge_work(
        &mut self,
        _control: &CollectionControl,
        _units: usize,
    ) -> Result<(), CollectionOutcome> {
        todo!("walk port lands with the implementation commit")
    }
}
