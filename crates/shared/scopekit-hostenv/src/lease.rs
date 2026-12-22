//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Physical file-descriptor reserve leases: a process-wide, mutex-held
//! ledger that hands out bounded per-class allowances and takes them
//! back when the lease guard drops.
//!
//! Ported from the lease mechanism in `src/discovery/sweep_attribution.rs`
//! (`LeaseClass`, `ReservationState`, `ReservationOwner`, `FdLease`,
//! `IoResources`) at base `85a4fb307` (blob-identical at `810cadbdb`).
//! The census that computes policies, the phase boundaries that call
//! `for_examined`/`reconcile`, the pool routing behind
//! `ProofPools::for_lease`, and every report string stay in the
//! application; see `CALLERS.md`.
//!
//! Three serving shapes against the in-tree code: typed [`LeaseError`]
//! instead of `String` (S1-style); the immediate envelope passed in via
//! [`LeasePolicy::immediate_fds`] because reserves stay named constants
//! in the app (S6); [`ReservationOwner::snapshot`] supersedes the two
//! `cfg(test)` tuple readers so tests observe full state (S7); and
//! [`FdLease::is_immediate_io`] serves the staying pool router (S8).
//! Overflow behavior is preserved verbatim by identical arithmetic.

use std::sync::{Arc, Mutex};

/// The allowance envelope one reservation owner enforces. The app builds
/// it from its census `SegmentPolicy` plus its `IMMEDIATE_FDS` reserve.
/// No `Default`: a zero immediate envelope would silently disable the
/// immediate classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeasePolicy {
    pub headroom: usize,
    pub workers: usize,
    pub retained: usize,
    /// The application's immediate reserve (`IMMEDIATE_FDS` = 3). Sound
    /// configurations need at least the maximum immediate spend: one
    /// pin plus one two-handle transient, i.e. 3. Below that floor the
    /// gate still opens (`headroom >= immediate_fds`) while `reserved`
    /// budgets less than the spend, so the ledger's own total invariant
    /// fires fail-closed. The in-tree constant is 3; the app passes 3.
    pub immediate_fds: usize,
}

impl LeasePolicy {
    /// Total reservation this policy allows: the immediate envelope when
    /// headroom covers it, plus retained pins, plus two handles per
    /// worker. Identical arithmetic to the in-tree formula, including
    /// its overflow behavior on insane inputs.
    pub fn reserved(self) -> usize {
        usize::from(self.headroom >= self.immediate_fds) * self.immediate_fds
            + self.retained
            + 2 * self.workers
    }
}

/// Why a lease operation was refused. The app maps these to its report
/// strings at switch-over (`NoHeadroom` to `FD_RESOURCE_REASON`, the
/// boundary refusal to the census-boundary message); the strings stay
/// in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseError {
    /// Class allowance, examined budget, or reconcile allowance
    /// arithmetic exhausted.
    NoHeadroom,
    /// Reconcile refused: census already complete, live leases cross
    /// the boundary, or the new reserve exceeds headroom.
    BoundaryNotQuiescent,
}

impl std::fmt::Display for LeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Debug rendering, not the application report strings (those
        // stay in the app beside the mapping).
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LeaseError {}

/// Lease classes: retained pins, worker pairs, and the immediate pin/io
/// envelope. The cell each class charges is part of the mechanism.
#[derive(Debug, Clone, Copy)]
enum LeaseClass {
    Retained,
    Worker,
    ImmediatePin,
    ImmediateIo,
}

#[derive(Debug)]
struct ReservationState {
    policy: LeasePolicy,
    used: [usize; 4],
    peak: [usize; 4],
    peak_total: usize,
    examined: usize,
    peak_examined: usize,
    examined_limit: usize,
    census_complete: bool,
    peak_allowance: usize,
}

/// Observable ledger state (used, peaks, examined counters, phase flag).
/// Supersedes the in-tree `state_for_test` tuple and `examined_for_test`
/// pair so tests observe full state through one typed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseSnapshot {
    pub used: [usize; 4],
    pub peak: [usize; 4],
    pub peak_total: usize,
    pub peak_allowance: usize,
    pub examined: usize,
    pub peak_examined: usize,
    pub examined_limit: usize,
    pub census_complete: bool,
}

/// All speculative pins, accepted pins, rereads and phase-D operations use
/// this same physical owner; work-budget shadows never clone its allowance.
#[derive(Clone)]
pub struct ReservationOwner {
    state: Arc<Mutex<ReservationState>>,
}

impl ReservationOwner {
    pub fn new(policy: impl Into<LeasePolicy>) -> Self {
        let policy = policy.into();
        assert!(policy.reserved() <= policy.headroom);
        Self {
            state: Arc::new(Mutex::new(ReservationState {
                policy,
                used: [0; 4],
                peak: [0; 4],
                peak_total: 0,
                examined: 0,
                peak_examined: 0,
                examined_limit: 0,
                census_complete: false,
                peak_allowance: policy.reserved(),
            })),
        }
    }

    /// The deep-scan phase reserves custody without starting confirmation
    /// workers. Its immediate envelope remains available for scan I/O.
    pub fn for_examined(policy: impl Into<LeasePolicy>, cap: usize) -> Self {
        let policy = policy.into();
        assert_eq!((policy.workers, policy.retained), (0, 0));
        let owner = Self::new(policy);
        let mut state = owner.state.lock().unwrap();
        state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved()));
        state.peak_allowance = policy.reserved() + state.examined_limit;
        drop(state);
        owner
    }

    pub fn examined_capacity(&self) -> usize {
        let state = self.state.lock().unwrap();
        if state.census_complete {
            0
        } else {
            state.examined_limit
        }
    }

    pub fn examined(&self) -> Result<FdLease, LeaseError> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.examined >= state.examined_limit {
            return Err(LeaseError::NoHeadroom);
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
    pub fn reconcile(&self, policy: impl Into<LeasePolicy>) -> Result<(), LeaseError> {
        let policy = policy.into();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.used != [0; 4] || policy.reserved() > policy.headroom {
            return Err(LeaseError::BoundaryNotQuiescent);
        }
        let allowance = policy
            .reserved()
            .checked_add(state.examined)
            .ok_or(LeaseError::NoHeadroom)?;
        state.policy = policy;
        state.census_complete = true;
        state.peak_allowance = state.peak_allowance.max(allowance);
        Ok(())
    }

    fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, LeaseError> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let policy = state.policy;
        let (cell, limit) = match class {
            LeaseClass::Retained => (0, policy.retained),
            LeaseClass::Worker => (1, 2 * policy.workers),
            LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= policy.immediate_fds)),
            LeaseClass::ImmediateIo => {
                (3, usize::from(policy.headroom >= policy.immediate_fds) * 2)
            }
        };
        let next = state.used[cell]
            .checked_add(count)
            .filter(|next| *next <= limit)
            .ok_or(LeaseError::NoHeadroom)?;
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

    pub fn batch(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: false,
        }
    }

    pub fn immediate(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: true,
        }
    }

    /// Full ledger snapshot for tests and switch-over diagnostics.
    /// Panics on a poisoned mutex, like the in-tree tuple reader it
    /// supersedes.
    pub fn snapshot(&self) -> LeaseSnapshot {
        let state = self.state.lock().unwrap();
        LeaseSnapshot {
            used: state.used,
            peak: state.peak,
            peak_total: state.peak_total,
            peak_allowance: state.peak_allowance,
            examined: state.examined,
            peak_examined: state.peak_examined,
            examined_limit: state.examined_limit,
            census_complete: state.census_complete,
        }
    }
}

/// A lease has no handle itself. Its actual owner drops the handle first.
pub struct FdLease {
    owner: ReservationOwner,
    cell: usize,
    count: usize,
    immediate_io: bool,
}

impl FdLease {
    /// Whether this lease routes to the immediate pool. Serves the
    /// staying `ProofPools::for_lease`, which reads this flag.
    pub fn is_immediate_io(&self) -> bool {
        self.immediate_io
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
pub struct IoResources {
    owner: ReservationOwner,
    immediate: bool,
}

impl IoResources {
    pub fn same_owner(&self, owner: &ReservationOwner) -> bool {
        Arc::ptr_eq(&self.owner.state, &owner.state)
    }

    pub fn pin(&self) -> Result<FdLease, LeaseError> {
        self.owner.reserve(
            if self.immediate {
                LeaseClass::ImmediatePin
            } else {
                LeaseClass::Retained
            },
            1,
        )
    }

    pub fn transient(&self) -> Result<FdLease, LeaseError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(headroom: usize, workers: usize, retained: usize) -> LeasePolicy {
        LeasePolicy {
            headroom,
            workers,
            retained,
            immediate_fds: 3,
        }
    }

    /// `FdLease` has no `Debug` (like the in-tree guard), so refusals
    /// assert through `matches!` instead of `unwrap_err`.
    fn assert_refused(result: Result<FdLease, LeaseError>, want: LeaseError) {
        assert!(
            matches!(result, Err(got) if got == want),
            "expected refusal {want:?}"
        );
    }

    #[test]
    fn reserved_sums_envelope_retained_and_workers() {
        assert_eq!(policy(64, 4, 10).reserved(), 3 + 10 + 8);
        // No envelope below the immediate floor (0 + 10 + 8).
        assert_eq!(policy(2, 4, 10).reserved(), 18);
        assert_eq!(policy(3, 0, 0).reserved(), 3);
        assert_eq!(policy(0, 0, 0).reserved(), 0);
    }

    #[test]
    fn immediate_envelope_is_a_parameter_not_a_constant() {
        // The S6 shape: the app passes its reserve in. Every sound value
        // must flow into both the gate and the formula (a hardcoded 3
        // fails the reserved() assertions for imm != 3).
        for imm in [3usize, 4, 5, 8] {
            let sized = LeasePolicy {
                headroom: 64,
                workers: 1,
                retained: 1,
                immediate_fds: imm,
            };
            assert_eq!(sized.reserved(), imm + 1 + 2, "imm={imm}");
            let owner = ReservationOwner::new(sized);
            // Headroom 64 covers every envelope here: pin and transient
            // both succeed (full immediate spend, 3 handles).
            let pin = owner.immediate().pin();
            assert!(pin.is_ok(), "imm={imm}");
            assert!(owner.immediate().transient().is_ok(), "imm={imm}");
            drop(pin);
            // One below the envelope the gate refuses.
            let floor = LeasePolicy {
                headroom: imm - 1,
                workers: 0,
                retained: 0,
                immediate_fds: imm,
            };
            let gated = ReservationOwner::new(floor);
            assert_refused(gated.immediate().pin(), LeaseError::NoHeadroom);
            assert_refused(gated.immediate().transient(), LeaseError::NoHeadroom);
        }
    }

    #[test]
    #[should_panic(expected = "total <= policy.reserved()")]
    fn immediate_envelope_below_floor_fires_invariant() {
        // Below the soundness floor (less than the max immediate spend
        // of 3) the gate opens while the budget covers nothing: the
        // ledger's own total invariant fires fail-closed instead of
        // over-admitting. The in-tree constant is 3 and unreachable
        // below it, so this panic is the faithful consequence of the
        // identical arithmetic, not a divergence.
        let owner = ReservationOwner::new(LeasePolicy {
            headroom: 0,
            workers: 0,
            retained: 0,
            immediate_fds: 0,
        });
        let _ = owner.immediate().pin();
    }

    #[test]
    fn new_seeds_peak_allowance() {
        let owner = ReservationOwner::new(policy(64, 4, 10));
        let snap = owner.snapshot();
        assert_eq!(snap.used, [0; 4]);
        assert_eq!(snap.peak_allowance, 21);
        assert!(!snap.census_complete);
    }

    #[test]
    #[should_panic]
    fn new_rejects_reserve_over_headroom() {
        let _ = ReservationOwner::new(policy(4, 4, 10));
    }

    #[test]
    fn pin_and_transient_enforce_class_limits() {
        let owner = ReservationOwner::new(policy(64, 2, 3));
        let batch = owner.batch();
        // Retained pins: exactly 3, the 4th refuses.
        let mut pins = Vec::new();
        for _ in 0..3 {
            pins.push(batch.pin().expect("retained pin within limit"));
        }
        assert_refused(batch.pin(), LeaseError::NoHeadroom);
        assert!(!pins[0].is_immediate_io());
        // Worker transients: 2*2 = 4 handles, i.e. 2 leases of 2; the
        // 3rd lease (6 > 4) refuses.
        let mut transients = Vec::new();
        for _ in 0..2 {
            transients.push(batch.transient().expect("transient within limit"));
        }
        assert_refused(batch.transient(), LeaseError::NoHeadroom);
        let snap = owner.snapshot();
        assert_eq!(snap.used, [3, 4, 0, 0]);
        assert_eq!(snap.peak, [3, 4, 0, 0]);
        // Dropping returns allowance exactly once: all back to zero.
        drop(pins);
        drop(transients);
        assert_eq!(owner.snapshot().used, [0; 4]);
        // Peaks are sticky.
        assert_eq!(owner.snapshot().peak, [3, 4, 0, 0]);
    }

    #[test]
    fn immediate_envelope_needs_headroom() {
        let owner = ReservationOwner::new(policy(64, 0, 0));
        let immediate = owner.immediate();
        // One immediate pin; a second refuses.
        let pin = immediate.pin().expect("immediate pin within envelope");
        assert!(!pin.is_immediate_io());
        assert_refused(immediate.pin(), LeaseError::NoHeadroom);
        // One immediate transient (2 handles); a second refuses.
        let io = immediate.transient().expect("immediate io within envelope");
        assert!(io.is_immediate_io());
        assert_refused(immediate.transient(), LeaseError::NoHeadroom);
        drop(pin);
        drop(io);
        assert_eq!(owner.snapshot().used, [0; 4]);
        // Below the floor the envelope is closed.
        let poor = ReservationOwner::new(policy(2, 0, 0));
        assert_refused(poor.immediate().pin(), LeaseError::NoHeadroom);
        assert_refused(poor.immediate().transient(), LeaseError::NoHeadroom);
    }

    #[test]
    fn immediate_flag_matrix_by_construction() {
        // Only immediate transients set the routing flag; every other
        // mint path clears it. (The flag is module-private in-tree, so
        // this matrix plus the byte-diff is its parity evidence.)
        let exam = ReservationOwner::for_examined(policy(64, 0, 0), 4);
        assert!(!exam.examined().expect("ex").is_immediate_io());
        assert!(!exam.immediate().pin().expect("ipin").is_immediate_io());
        assert!(exam.immediate().transient().expect("itr").is_immediate_io());
        let owner = ReservationOwner::new(policy(64, 2, 2));
        assert!(!owner.batch().pin().expect("pin").is_immediate_io());
        assert!(!owner.batch().transient().expect("tr").is_immediate_io());
    }

    #[test]
    fn batch_and_immediate_share_one_owner() {
        let owner = ReservationOwner::new(policy(64, 1, 1));
        let other = ReservationOwner::new(policy(64, 1, 1));
        assert!(owner.batch().same_owner(&owner));
        assert!(owner.immediate().same_owner(&owner));
        assert!(!owner.batch().same_owner(&other));
        assert!(!other.immediate().same_owner(&owner));
    }

    #[test]
    fn examined_budget_counts_down_to_its_cap() {
        let owner = ReservationOwner::for_examined(policy(64, 0, 0), 2);
        assert_eq!(owner.examined_capacity(), 2);
        let a = owner.examined().expect("first examined");
        let b = owner.examined().expect("second examined");
        assert_refused(owner.examined(), LeaseError::NoHeadroom);
        assert!(!a.is_immediate_io());
        let snap = owner.snapshot();
        assert_eq!((snap.examined, snap.peak_examined), (2, 2));
        assert_eq!(snap.examined_limit, 2);
        drop(a);
        assert_eq!(owner.snapshot().examined, 1);
        drop(b);
        assert_eq!(owner.snapshot().examined, 0);
        assert_eq!(owner.snapshot().peak_examined, 2);
    }

    #[test]
    fn examined_cap_clamps_to_free_headroom() {
        let owner = ReservationOwner::for_examined(policy(10, 0, 0), 100);
        // reserved() is 3, headroom 10: the cap clamps to 7.
        assert_eq!(owner.examined_capacity(), 7);
        assert_eq!(owner.snapshot().peak_allowance, 3 + 7);
    }

    #[test]
    #[should_panic]
    fn for_examined_rejects_workers() {
        let _ = ReservationOwner::for_examined(policy(64, 1, 0), 2);
    }

    #[test]
    fn reconcile_swaps_policy_at_a_quiescent_boundary() {
        let owner = ReservationOwner::for_examined(policy(64, 0, 0), 4);
        let lease = owner.examined().expect("examined before reconcile");
        owner
            .reconcile(policy(32, 2, 2))
            .expect("quiescent reconcile succeeds");
        let snap = owner.snapshot();
        assert!(snap.census_complete);
        assert_eq!(snap.examined_limit, 4);
        // Examined capacity closes after the census.
        assert_eq!(owner.examined_capacity(), 0);
        assert_refused(owner.examined(), LeaseError::NoHeadroom);
        drop(lease);
        // Class leases spend the new allowance now.
        let batch = owner.batch();
        let _pins: Vec<_> = (0..2).map(|_| batch.pin().expect("pin")).collect();
        assert_refused(batch.pin(), LeaseError::NoHeadroom);
    }

    #[test]
    fn reconcile_refuses_live_leases_double_census_and_over_reserve() {
        let owner = ReservationOwner::new(policy(64, 2, 2));
        let pin = owner.batch().pin().expect("pin");
        assert_eq!(
            owner.reconcile(policy(64, 2, 2)).unwrap_err(),
            LeaseError::BoundaryNotQuiescent
        );
        drop(pin);
        owner
            .reconcile(policy(64, 2, 2))
            .expect("quiescent reconcile succeeds");
        assert_eq!(
            owner.reconcile(policy(64, 2, 2)).unwrap_err(),
            LeaseError::BoundaryNotQuiescent
        );
        let fresh = ReservationOwner::new(policy(64, 0, 0));
        assert_eq!(
            fresh.reconcile(policy(4, 4, 10)).unwrap_err(),
            LeaseError::BoundaryNotQuiescent
        );
    }

    #[test]
    fn reconcile_overflow_refuses_without_panic() {
        // reserved() itself does not overflow here but reserved+examined
        // does: the checked add refuses instead of wrapping.
        let owner = ReservationOwner::for_examined(policy(64, 0, 0), 4);
        let _lease = owner.examined().expect("examined");
        let huge = LeasePolicy {
            headroom: usize::MAX,
            workers: 0,
            retained: usize::MAX - 3,
            immediate_fds: 3,
        };
        assert_eq!(huge.reserved(), usize::MAX);
        assert_eq!(owner.reconcile(huge).unwrap_err(), LeaseError::NoHeadroom);
    }

    #[test]
    fn error_is_an_error_type() {
        let error: Box<dyn std::error::Error> = Box::new(LeaseError::NoHeadroom);
        assert_eq!(error.to_string(), "NoHeadroom");
        assert_eq!(
            LeaseError::BoundaryNotQuiescent.to_string(),
            "BoundaryNotQuiescent"
        );
    }

    /// Poison the owner's mutex deterministically: the holder locks,
    /// signals, then panics while holding; the main thread's lock can
    /// only resolve after the poison lands.
    fn poisoned_owner() -> ReservationOwner {
        use std::sync::{Arc, Barrier};
        let owner = ReservationOwner::new(policy(64, 1, 1));
        let barrier = Arc::new(Barrier::new(2));
        let state = owner.state.clone();
        let barrier_holder = barrier.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state.lock().unwrap();
            barrier_holder.wait();
            panic!("intentional poison");
        });
        barrier.wait();
        assert!(holder.join().is_err());
        owner
    }

    #[test]
    fn poisoned_readers_recover_like_in_tree() {
        let owner = poisoned_owner();
        // examined/reserve/drop recover through into_inner.
        let lease = owner.examined();
        assert!(lease.is_err(), "examined_limit is 0, but must not panic");
        let _pin = owner.batch().pin().expect("pin recovers");
        drop(owner);
    }

    #[test]
    fn poisoned_drop_returns_allowance() {
        let owner = ReservationOwner::new(policy(64, 1, 1));
        let pin = owner.batch().pin().expect("pin");
        // Poison while the lease is live, then drop through poison.
        use std::sync::{Arc, Barrier};
        let barrier = Arc::new(Barrier::new(2));
        let state = owner.state.clone();
        let barrier_holder = barrier.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state.lock().unwrap();
            barrier_holder.wait();
            panic!("intentional poison");
        });
        barrier.wait();
        assert!(holder.join().is_err());
        drop(pin);
        // The drop recovered and returned the handle. The mutex stays
        // poisoned (snapshot would panic), so observe through a
        // recovering call instead: a fresh pin must succeed.
        let _second = owner.batch().pin().expect("allowance was returned");
    }

    #[test]
    fn poisoned_capacity_and_snapshot_panic_like_in_tree() {
        let owner = poisoned_owner();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.examined_capacity()
            }))
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { owner.snapshot() }))
                .is_err()
        );
    }
}
