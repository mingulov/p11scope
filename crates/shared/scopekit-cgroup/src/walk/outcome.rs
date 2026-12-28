//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Walk outcomes, locators, and sample answers.
//!
//! Port of the outcome section of `src/scope/inventory_cgroup.rs`.

use super::control::{CollectionControl, CollectionStop};
use super::limits::CgroupWork;
use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Finite reasons never carry descendant names, paths, or malformed PID text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CgroupIncomplete {
    DirectoryLimit,
    DepthLimit,
    MemberLimit,
    FileBytesLimit,
    TotalBytesLimit,
    PathBytesLimit,
    WorkLimit,
    FdLimit,
    MalformedMembership,
    UnreadableMembership,
    UnreadableDirectory,
    /// A known directory could not be opened again, for a reason that does
    /// not say what became of it.
    ReplacedDirectory,
    /// Proven: the group is not there any more. A cgroup can only be removed
    /// when no program is in it, so its members have ended or were moved.
    RemovedDirectory,
    /// The same of the watched cgroup itself. Nobody is in it, and none that
    /// is made with its name later is this one.
    WatchedRemoved,
    UnsupportedMembership,
    ChangedMembership,
    Continuation,
    DiscoverySlice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionOutcome {
    Complete,
    Incomplete(CgroupIncomplete),
    Cancelled(CollectionStop),
}

pub(crate) fn incomplete(reason: CgroupIncomplete) -> CollectionOutcome {
    CollectionOutcome::Incomplete(reason)
}

pub(crate) fn checkpoint(control: &CollectionControl) -> Result<(), CollectionOutcome> {
    control.check().map_err(CollectionOutcome::Cancelled)
}

/// Bounded root-relative scheduling hint; not current membership evidence.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct MemberLocator {
    relative: PathBuf,
    device: u64,
    inode: u64,
}

impl MemberLocator {
    #[cfg(test)]
    pub(crate) fn for_test(relative: PathBuf, device: u64, inode: u64) -> Self {
        Self {
            relative,
            device,
            inode,
        }
    }

    pub(crate) fn key(&self) -> (u64, u64) {
        (self.device, self.inode)
    }

    pub(crate) fn bytes(&self) -> usize {
        self.relative.as_os_str().as_bytes().len()
    }

    pub(crate) fn from_parts(relative: PathBuf, device: u64, inode: u64) -> Self {
        Self {
            relative,
            device,
            inode,
        }
    }

    pub(crate) fn relative(&self) -> &std::path::Path {
        &self.relative
    }
}

pub struct CandidateBatch {
    pub candidates: BTreeMap<u32, MemberLocator>,
    /// A complete traversal still supplies only candidates, never scope absence.
    pub outcome: CollectionOutcome,
    /// Groups that were removed while this pass read them. They do not stop
    /// the traversal, but it may not have seen who was in them.
    pub removed: usize,
    pub work: CgroupWork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipOutcome {
    Present,
    AbsentAtLeaf,
    Unknown(CgroupIncomplete),
    Cancelled(CollectionStop),
}

pub struct MembershipSamples {
    pub(crate) observations: BTreeMap<u32, MembershipOutcome>,
    pub(crate) request_groups: BTreeMap<u32, usize>,
    pub(crate) groups: Vec<SampleGroup>,
    /// Completion of these requests only, not a census or residency receipt.
    pub outcome: CollectionOutcome,
    pub work: CgroupWork,
}

impl MembershipSamples {
    /// Resolve one requested PID without materializing a bulk fallback after
    /// exhaustion. Missing/unstarted requests remain unknown; group replacement
    /// invalidates that group's observations without rewriting every entry.
    pub fn answer(&self, pid: u32) -> MembershipOutcome {
        if let Some(index) = self.request_groups.get(&pid) {
            let group = &self.groups[*index];
            if !group.invalidated
                && let Some(answer) = self.observations.get(&pid)
            {
                return *answer;
            }
            if let Some(fallback) = group.fallback {
                return fallback;
            }
        }
        match self.outcome {
            CollectionOutcome::Incomplete(reason) => MembershipOutcome::Unknown(reason),
            CollectionOutcome::Cancelled(reason) => MembershipOutcome::Cancelled(reason),
            CollectionOutcome::Complete => {
                MembershipOutcome::Unknown(CgroupIncomplete::Continuation)
            }
        }
    }

    pub(crate) fn empty(outcome: CollectionOutcome, work: CgroupWork) -> Self {
        Self {
            observations: BTreeMap::new(),
            request_groups: BTreeMap::new(),
            groups: Vec::new(),
            outcome,
            work,
        }
    }
}

#[derive(Default)]
pub(crate) struct SampleGroup {
    pub(crate) fallback: Option<MembershipOutcome>,
    pub(crate) invalidated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_skips_invalidated_group_observations() {
        // Group replacement invalidates that group's observations: an
        // observation recorded before the replacement must not answer,
        // the group's fallback does. Kills M24 (dropped invalidation
        // conjunct) with no concurrency: the state is constructed
        // directly, the way a mid-sample replacement leaves it.
        let samples = MembershipSamples {
            observations: BTreeMap::from([(7, MembershipOutcome::Present)]),
            request_groups: BTreeMap::from([(7, 0)]),
            groups: vec![SampleGroup {
                invalidated: true,
                fallback: Some(MembershipOutcome::Unknown(
                    CgroupIncomplete::ReplacedDirectory,
                )),
            }],
            outcome: CollectionOutcome::Complete,
            work: CgroupWork::default(),
        };
        assert_eq!(
            samples.answer(7),
            MembershipOutcome::Unknown(CgroupIncomplete::ReplacedDirectory)
        );
        // Control: a live group still answers its observation.
        let live = MembershipSamples {
            observations: BTreeMap::from([(7, MembershipOutcome::Present)]),
            request_groups: BTreeMap::from([(7, 0)]),
            groups: vec![SampleGroup::default()],
            outcome: CollectionOutcome::Complete,
            work: CgroupWork::default(),
        };
        assert_eq!(live.answer(7), MembershipOutcome::Present);
    }
}
