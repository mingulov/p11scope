//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

use super::standing::{Audited, EraMove};

impl InstanceRouter {
    pub(crate) fn take_observation_losses(&mut self) -> Vec<ObservationLoss> {
        self.observations.take_losses()
    }

    /// The next fault move was raised for a hook-program miss: that audit
    /// carries each key's newest observation into the new era, so an
    /// unchanged load re-proves onto its previous instance (continuity
    /// uncertain across the miss, disclosed) instead of minting.
    pub(crate) fn note_hook_miss_era(&mut self) {
        self.standing.miss_era_raised();
    }

    fn clear_carry(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.observations.carry_count());
        self.observations.clear_carry();
    }

    /// Drop every observation and, with each, its key's birth
    /// retry: a retry belongs to the observed incarnation, so it
    /// leaves when the observation does.
    fn clear_observations(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(
            self.observations
                .key_count()
                .saturating_add(self.observations.absence_count()),
        );
        for key in self.observations.clear() {
            self.retries.disarm(&key);
        }
    }

    /// No observation, live or carried, may join another call.
    fn forget_observations(&mut self) {
        self.clear_observations();
        self.clear_carry();
    }

    /// Room for one more observed key; the keys evicted for it end their
    /// birth retries too.
    pub(super) fn make_room_for(&mut self, key: (ImageKey, u32)) {
        let evicted = self.observations.make_room_for(key);
        self.counts.observed_evicted(evicted.len());
        for key in evicted {
            self.retries.disarm(&key);
        }
    }

    /// Moves every key's newest observation into the carry.
    fn carry_observations(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.observations.key_count());
        self.observations.carry_into_next_era();
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only:
    /// (router image_failed, faulted key count, faulted-overflow latch).
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn coverage_state_for_test(&self) -> (bool, usize, bool) {
        self.standing.coverage_state()
    }

    /// Apply the full current fault/sticky cells before routing. Required-hook
    /// health is audited by the Session owner; its failure calls
    /// `fail_image_coverage` and is never repaired by an ordinary era change.
    pub(crate) fn audit(&mut self, fault: u64, sticky: u64, misses: u64) -> Vec<(u64, Route)> {
        let audited = self.standing.audit(fault, sticky, misses);
        self.apply_audit(audited)
    }

    pub(super) fn apply_audit(&mut self, audited: Audited) -> Vec<(u64, Route)> {
        let (sticky, moved) = match audited {
            Audited::AlreadyExhausted => {
                return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
            }
            Audited::Exhausted => {
                self.forget_observations();
                return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
            }
            Audited::Standing { sticky, moved } => (sticky, moved),
        };
        let mut resolved = Vec::new();
        if sticky {
            resolved.extend(self.fail_pending(|_| true, UnknownReason::Sticky));
        }
        let reason = match moved {
            EraMove::None => return resolved,
            EraMove::Fault { for_miss: true } => {
                self.counts.fault_era(true);
                self.carry_observations();
                self.clear_observations();
                UnknownReason::FaultEra
            }
            EraMove::Fault { for_miss: false } => {
                self.counts.fault_era(false);
                self.forget_observations();
                UnknownReason::FaultEra
            }
            EraMove::UncoveredMiss => {
                self.counts.uncovered_miss_era();
                self.forget_observations();
                UnknownReason::FaultEra
            }
            EraMove::FenceSpent => {
                self.forget_observations();
                UnknownReason::AuthorityExhausted
            }
        };
        resolved.extend(self.fail_pending(|_| true, reason));
        resolved
    }

    /// Hooks were skipped: a call that waits for a scan can no longer be
    /// proven, while the retained observations still stand for the calls made
    /// before the skip.
    pub(crate) fn lose_waiting_before_skip(&mut self) -> Vec<(u64, Route)> {
        self.fail_pending(|_| true, UnknownReason::FaultEra)
    }

    pub(crate) fn fail_image_coverage(&mut self) -> Vec<(u64, Route)> {
        self.standing.image_coverage_failed();
        self.forget_observations();
        self.fail_pending(|_| true, UnknownReason::CoverageFault)
    }

    /// The scoped twin of [`Self::fail_image_coverage`] for a collected
    /// quantum whose audit proves a bounded loss with stable eras: fail
    /// this quantum's history (observations cleared, every pending call
    /// shed as CoverageFault) without latching and without advancing the
    /// shared fault era. Clearing forces fresh scans, which mint from the
    /// still-authoritative live counters: the audit proves the loss is
    /// bounded and exactly quantified inside this quantum (exact
    /// malformed/discard deltas with a stable fault bracket and readable
    /// counters — `discarded()` counts kernel-discarded reservations the
    /// reader consumed, an exact count, not an unscoped gap); calls
    /// rejoin only on an exact epoch match, so continuity is re-proven
    /// rather than assumed (JK-22: one bad quantum must not void every
    /// key row). BPF-side faults still advance the era and still refuse
    /// old stamps globally.
    pub(crate) fn fail_quantum_coverage(&mut self) -> Vec<(u64, Route)> {
        self.forget_observations();
        self.fail_pending(|_| true, UnknownReason::CoverageFault)
    }

    pub(crate) fn refuse_exhaustion(&mut self) -> Vec<(u64, Route)> {
        self.standing.authority_exhausted();
        self.forget_observations();
        self.fail_pending(|_| true, UnknownReason::AuthorityExhausted)
    }
}
