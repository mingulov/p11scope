//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Walk outcomes, locators, and sample answers (stub).

use super::control::CollectionStop;
use super::limits::CgroupWork;
use std::collections::BTreeMap;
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
    ReplacedDirectory,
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

/// Bounded root-relative scheduling hint; not current membership evidence.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct MemberLocator {
    relative: PathBuf,
    device: u64,
    inode: u64,
}

pub struct CandidateBatch {
    pub candidates: BTreeMap<u32, MemberLocator>,
    /// A complete traversal still supplies only candidates, never scope absence.
    pub outcome: CollectionOutcome,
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
    /// Completion of these requests only, not a census or residency receipt.
    pub outcome: CollectionOutcome,
    pub work: CgroupWork,
}

impl MembershipSamples {
    /// Resolve one requested PID without materializing a bulk fallback after
    /// exhaustion. Missing/unstarted requests remain unknown; group replacement
    /// invalidates that group's observations without rewriting every entry.
    pub fn answer(&self, _pid: u32) -> MembershipOutcome {
        todo!("walk port lands with the implementation commit")
    }
}
