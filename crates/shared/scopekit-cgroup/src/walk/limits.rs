//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Walk limits, quotas, and the per-collection budget.
//!
//! Port of the budget section of `src/scope/inventory_cgroup.rs`.
//!
//! TODO(81-X6): when `scopekit-credit` joins the workspace, the work counter
//! inside [`CgroupWalkBudget`] becomes a `Credit` field (`try_units`,
//! verdicts identical); the multi-limit policy, typed incompletes and the
//! discovery slice stay here. The base of this lane has no credit crate, so
//! the budget is a local transcription of the in-app owner.

use super::control::{CollectionControl, CollectionProgress};
use super::outcome::{CgroupIncomplete, CollectionOutcome, checkpoint, incomplete};
use std::collections::{BTreeMap, BTreeSet};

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
    pub(crate) limits: CgroupWalkLimits,
    pub used: CgroupWork,
    file_reads: BTreeMap<(u64, u64), usize>,
    candidate_pids: BTreeSet<u32>,
    pub(crate) retained_fds: usize,
    slice_end: Option<usize>,
    /// Stall-detection sink, installed by the cgroup collector only:
    /// each successful charge then bumps it once, so a past-deadline wait
    /// can tell a progressing walk from a wedged one.
    progress: Option<CollectionProgress>,
}

impl CgroupWalkBudget {
    pub fn new(limits: CgroupWalkLimits) -> Self {
        Self {
            limits,
            used: CgroupWork::default(),
            file_reads: BTreeMap::new(),
            candidate_pids: BTreeSet::new(),
            retained_fds: 0,
            slice_end: None,
            progress: None,
        }
    }

    /// Installs the stall-detection sink (cgroup collector only).
    pub fn set_progress(&mut self, progress: CollectionProgress) {
        self.progress = Some(progress);
    }

    pub fn charge_work(
        &mut self,
        control: &CollectionControl,
        units: usize,
    ) -> Result<(), CollectionOutcome> {
        checkpoint(control)?;
        if units > self.limits.work_units.saturating_sub(self.used.units) {
            return Err(incomplete(CgroupIncomplete::WorkLimit));
        }
        if self
            .slice_end
            .is_some_and(|end| units > end.saturating_sub(self.used.units))
        {
            return Err(incomplete(CgroupIncomplete::DiscoverySlice));
        }
        self.used.units += units;
        // A successful charge is a completed bounded step for stall
        // detection (no-op unless the cgroup collector installed the
        // sink): one heartbeat per charge call, not per unit. Only
        // successful charges bump: refused work never ran.
        if let Some(progress) = &self.progress {
            progress.bump();
        }
        Ok(())
    }

    /// Units still chargeable under the work allowance and the
    /// discovery slice, mirroring [`Self::charge_work`]'s two bounds.
    pub fn remaining_work(&self) -> usize {
        let end = self.slice_end.map_or(self.limits.work_units, |end| {
            end.min(self.limits.work_units)
        });
        end.saturating_sub(self.used.units)
    }

    pub(crate) fn directory(&mut self) -> Result<(), CollectionOutcome> {
        charge(
            &mut self.used.directories,
            1,
            self.limits.directories,
            CgroupIncomplete::DirectoryLimit,
        )
    }

    pub(crate) fn path(&mut self, bytes: usize) -> Result<(), CollectionOutcome> {
        charge(
            &mut self.used.path_bytes,
            bytes,
            self.limits.path_bytes,
            CgroupIncomplete::PathBytesLimit,
        )
    }

    pub(crate) fn candidate(
        &mut self,
        pid: u32,
        control: &CollectionControl,
    ) -> Result<(), CollectionOutcome> {
        if !self.candidate_pids.contains(&pid) {
            self.charge_work(control, 1)?;
            charge(
                &mut self.used.members,
                1,
                self.limits.members,
                CgroupIncomplete::MemberLimit,
            )?;
            self.candidate_pids.insert(pid);
        }
        Ok(())
    }

    pub(crate) fn fds(&mut self, count: usize) -> Result<(), CollectionOutcome> {
        if count > self.limits.open_fds {
            return Err(incomplete(CgroupIncomplete::FdLimit));
        }
        self.used.peak_open_fds = self.used.peak_open_fds.max(count);
        Ok(())
    }

    pub(crate) fn read_len(&self, key: (u64, u64)) -> Result<usize, CollectionOutcome> {
        let file_left = self
            .limits
            .file_bytes
            .saturating_sub(self.file_reads.get(&key).copied().unwrap_or(0));
        if file_left == 0 {
            return Err(incomplete(CgroupIncomplete::FileBytesLimit));
        }
        let total_left = self
            .limits
            .total_bytes
            .saturating_sub(self.used.membership_bytes);
        if total_left == 0 {
            return Err(incomplete(CgroupIncomplete::TotalBytesLimit));
        }
        Ok(super::stream::CHUNK.min(file_left).min(total_left))
    }

    pub(crate) fn read_bytes(&mut self, key: (u64, u64), bytes: usize) {
        self.used.membership_bytes += bytes;
        *self.file_reads.entry(key).or_default() += bytes;
    }

    pub(crate) fn slice_end(&self) -> Option<usize> {
        self.slice_end
    }

    pub(crate) fn set_slice_end(&mut self, end: Option<usize>) {
        self.slice_end = end;
    }
}

fn charge(
    used: &mut usize,
    amount: usize,
    limit: usize,
    reason: CgroupIncomplete,
) -> Result<(), CollectionOutcome> {
    if amount > limit.saturating_sub(*used) {
        return Err(incomplete(reason));
    }
    *used += amount;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_work_mirrors_charges_and_slice() {
        let control = CollectionControl::new(None);
        let mut budget = CgroupWalkBudget::new(CgroupWalkLimits {
            work_units: 10,
            ..CgroupWalkLimits::default()
        });
        assert_eq!(budget.remaining_work(), 10);
        budget.charge_work(&control, 3).expect("charge fits");
        assert_eq!(budget.remaining_work(), 7);
        budget.set_slice_end(Some(5));
        assert_eq!(budget.remaining_work(), 2);
        budget.set_slice_end(None);
        assert_eq!(budget.remaining_work(), 7);
    }
}
