//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Descriptor leases and proof pools.

use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) enum LeaseClass {
    Retained,
    Worker,
    ImmediatePin,
    ImmediateIo,
}

#[derive(Debug, Default)]
pub(super) struct ReservationState {
    pub(super) policy: SegmentPolicy,
    pub(super) used: [usize; 4],
    pub(super) peak: [usize; 4],
    pub(super) peak_total: usize,
    pub(super) examined: usize,
    pub(super) peak_examined: usize,
    pub(super) examined_limit: usize,
    pub(super) census_complete: bool,
    pub(super) peak_allowance: usize,
}

/// All speculative pins, accepted pins, rereads and phase-D operations use
/// this same physical owner; work-budget shadows never clone its allowance.
#[derive(Clone)]
pub(crate) struct ReservationOwner {
    pub(super) state: Arc<Mutex<ReservationState>>,
}

impl ReservationOwner {
    pub(crate) fn new(policy: SegmentPolicy) -> Self {
        assert!(policy.reserved() <= policy.headroom);
        Self {
            state: Arc::new(Mutex::new(ReservationState {
                policy,
                peak_allowance: policy.reserved(),
                ..ReservationState::default()
            })),
        }
    }

    /// The deep-scan phase reserves custody without starting confirmation
    /// workers. Its immediate envelope remains available for scan I/O.
    pub(crate) fn for_examined(policy: SegmentPolicy, cap: usize) -> Self {
        assert_eq!((policy.workers, policy.retained), (0, 0));
        let owner = Self::new(policy);
        let mut state = owner.state.lock().unwrap();
        state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved()));
        state.peak_allowance = policy.reserved() + state.examined_limit;
        drop(state);
        owner
    }

    pub(crate) fn examined_capacity(&self) -> usize {
        let state = self.state.lock().unwrap();
        if state.census_complete {
            0
        } else {
            state.examined_limit
        }
    }

    pub(crate) fn examined(&self) -> Result<FdLease, String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.examined >= state.examined_limit {
            return Err(FD_RESOURCE_REASON.into());
        }
        state.examined += 1;
        state.peak_examined = state.peak_examined.max(state.examined);
        state.peak_total = state
            .peak_total
            .max(state.examined + state.used.iter().sum::<usize>());
        drop(state);
        Ok(FdLease {
            owner: self.clone(),
            cell: 4,
            count: 1,
            immediate_io: false,
        })
    }

    /// The new census already counts all live custody, admitted and session
    /// FDs. Only additional confirmation handles spend its new allowance.
    /// No active worker/pin may cross this phase boundary.
    pub(crate) fn reconcile(&self, policy: SegmentPolicy) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.used != [0; 4] || policy.reserved() > policy.headroom {
            return Err("identity FD census requires a quiescent collection boundary".into());
        }
        let allowance = policy
            .reserved()
            .checked_add(state.examined)
            .ok_or_else(|| FD_RESOURCE_REASON.to_string())?;
        state.policy = policy;
        state.census_complete = true;
        state.peak_allowance = state.peak_allowance.max(allowance);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn examined_for_test(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap();
        (state.examined, state.peak_examined)
    }

    pub(super) fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let policy = state.policy;
        let (cell, limit) = match class {
            LeaseClass::Retained => (0, policy.retained),
            LeaseClass::Worker => (1, 2 * policy.workers),
            LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= IMMEDIATE_FDS)),
            LeaseClass::ImmediateIo => (3, usize::from(policy.headroom >= IMMEDIATE_FDS) * 2),
        };
        let next = state.used[cell]
            .checked_add(count)
            .filter(|next| *next <= limit)
            .ok_or_else(|| FD_RESOURCE_REASON.to_string())?;
        state.used[cell] = next;
        state.peak[cell] = state.peak[cell].max(next);
        let total = state.examined + state.used.iter().sum::<usize>();
        state.peak_total = state.peak_total.max(total);
        let custody = if state.census_complete {
            state.examined
        } else {
            state.examined_limit
        };
        assert!(total <= policy.reserved() + custody);
        drop(state);
        Ok(FdLease {
            owner: self.clone(),
            cell,
            count,
            immediate_io: matches!(class, LeaseClass::ImmediateIo),
        })
    }

    pub(crate) fn batch(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: false,
        }
    }
    pub(crate) fn immediate(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn state_for_test(&self) -> ([usize; 4], [usize; 4], usize, usize) {
        let state = self.state.lock().unwrap();
        (
            state.used,
            state.peak,
            state.peak_total,
            state.peak_allowance,
        )
    }
}

/// A lease has no handle itself. Its actual owner drops the handle first.
pub(crate) struct FdLease {
    pub(super) owner: ReservationOwner,
    pub(super) cell: usize,
    pub(super) count: usize,
    pub(super) immediate_io: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ProofPools<'p> {
    pub batch: Option<&'p ProofStatPool>,
    pub immediate: Option<&'p ProofStatPool>,
}

impl<'p> ProofPools<'p> {
    pub(super) fn for_lease(self, lease: Option<&FdLease>) -> Option<&'p ProofStatPool> {
        if lease.is_some_and(|lease| lease.immediate_io) {
            self.immediate
        } else {
            self.batch
        }
    }
}

impl Drop for FdLease {
    fn drop(&mut self) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let cell = if self.cell == 4 {
            &mut state.examined
        } else {
            &mut state.used[self.cell]
        };
        *cell = cell
            .checked_sub(self.count)
            .expect("a physical lease is returned once");
    }
}

#[derive(Clone)]
pub(crate) struct IoResources {
    pub(super) owner: ReservationOwner,
    pub(super) immediate: bool,
}

impl IoResources {
    pub(crate) fn same_owner(&self, owner: &ReservationOwner) -> bool {
        Arc::ptr_eq(&self.owner.state, &owner.state)
    }
    pub(crate) fn pin(&self) -> Result<FdLease, String> {
        self.owner.reserve(
            if self.immediate {
                LeaseClass::ImmediatePin
            } else {
                LeaseClass::Retained
            },
            1,
        )
    }
    pub(crate) fn transient(&self) -> Result<FdLease, String> {
        self.owner.reserve(
            if self.immediate {
                LeaseClass::ImmediateIo
            } else {
                LeaseClass::Worker
            },
            2,
        )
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
