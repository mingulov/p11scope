//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Proof pools and the application side of the descriptor leases; the
//! ledger itself is `scopekit_hostenv::lease`.

use super::*;
use scopekit_hostenv::lease::{FdLease, LeaseError, LeasePolicy};

/// The ledger's policy: the census numbers plus the immediate reserve the
/// attribution stage keeps for scan I/O.
impl From<SegmentPolicy> for LeasePolicy {
    fn from(policy: SegmentPolicy) -> Self {
        Self {
            headroom: policy.headroom,
            workers: policy.workers,
            retained: policy.retained,
            immediate_fds: IMMEDIATE_FDS,
        }
    }
}

/// The report text for a refused descriptor lease.
pub(crate) fn lease_refusal(error: LeaseError) -> String {
    match error {
        LeaseError::NoHeadroom => FD_RESOURCE_REASON.into(),
        LeaseError::BoundaryNotQuiescent => {
            "identity FD census requires a quiescent collection boundary".into()
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ProofPools<'p> {
    pub batch: Option<&'p ProofStatPool>,
    pub immediate: Option<&'p ProofStatPool>,
}

impl<'p> ProofPools<'p> {
    pub(super) fn for_lease(self, lease: Option<&FdLease>) -> Option<&'p ProofStatPool> {
        if lease.is_some_and(|lease| lease.is_immediate_io()) {
            self.immediate
        } else {
            self.batch
        }
    }
}

/// Declaration order closes the real pin before its reservation returns.
pub(crate) struct ReservedPin<P> {
    pub pin: P,
    pub _lease: Option<FdLease>,
}

/// An owned preparation has no references into its maps vector. It can move
/// between workers and the caller while retaining the original live pin.
pub(crate) struct PreparedConfirmation<P> {
    pub pin: ReservedPin<P>,
    pub before: ExeIdentity,
    pub entries: Vec<MapEntry>,
    pub ranges: Vec<(u64, u64)>,
    /// The validated survivor for a zombie-leader confirm, minted by
    /// `mint_member` and moved here after the reads. Scoped to this one
    /// confirm phase: the finish consumes it, so it always drops before
    /// any census boundary.
    pub member: Option<RetainedGroupMember>,
}
