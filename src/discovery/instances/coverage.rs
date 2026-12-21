//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

impl InstanceRouter {
    pub(crate) fn take_observation_losses(&mut self) -> Vec<ObservationLoss> {
        std::mem::take(&mut self.observation_losses)
    }

    /// The next fault move was raised for a hook-program miss: that audit
    /// carries each key's newest observation into the new era, so an
    /// unchanged load re-proves onto its previous instance (continuity
    /// uncertain across the miss, disclosed) instead of minting.
    pub(crate) fn note_hook_miss_era(&mut self) {
        self.miss_era_pending = true;
    }

    fn clear_carry(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.era_carry.len());
        self.era_carry.clear();
        self.carry_ranges = 0;
    }

    pub(super) fn drop_carry(&mut self, key: &(ImageKey, u32)) -> Option<Observed> {
        let old = self.era_carry.remove(key)?;
        self.carry_ranges -= old.ranges.len();
        Some(old)
    }

    /// Drop every observation and, with each, its key's birth
    /// retry: a retry belongs to the observed incarnation, so it
    /// leaves when the observation does (the callers meter the
    /// dropped rows; each retry drop is a point removal).
    fn clear_observations(&mut self) {
        for key in self.observed.keys() {
            self.birth_retry.remove(key);
        }
        self.observed.clear();
    }

    /// Evicts the first carried entry; false when the carry is empty.
    pub(super) fn evict_one_carry(&mut self) -> bool {
        let Some((_, old)) = self.era_carry.pop_first() else {
            return false;
        };
        self.carry_ranges -= old.ranges.len();
        true
    }

    /// Makes room for one more observed key under `observed_keys`, which
    /// live and carried keys share: carried entries go first, then the
    /// oldest live key (its late calls degrade, its IDs are reported).
    pub(super) fn make_room_for(&mut self, key: (ImageKey, u32)) {
        while self.observed.len() + self.era_carry.len() >= self.limits.observed_keys
            && !self.observed.contains_key(&key)
        {
            if self.evict_one_carry() {
                continue;
            }
            let Some(((owner, file_slot), evicted)) = self.observed.pop_first() else {
                break;
            };
            self.birth_retry.remove(&(owner, file_slot));
            let ids: Vec<_> = evicted
                .back()
                .into_iter()
                .flat_map(|o| o.partitions.iter().filter_map(|(_, id)| *id))
                .collect();
            if !ids.is_empty() {
                self.observation_losses.push(ObservationLoss {
                    image: ImageIdentity {
                        task_cookie: owner.cookie,
                        exec_id: owner.exec,
                    },
                    file_slot,
                    ids,
                });
            }
            self.ranges -= evicted.iter().map(|o| o.ranges.len()).sum::<usize>();
            self.absent.remove(&(owner, file_slot));
            self.counters.observed_evictions = self.counters.observed_evictions.saturating_add(1);
        }
        self.debug_check_absent_subset();
    }

    /// Moves the newest observation of every key with a minted instance
    /// into the carry (newer eras replace older carries), dropping keys
    /// whose latest scan proved the module unmapped, then bounds it.
    fn carry_observations(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.observed.len());
        for (key, list) in std::mem::take(&mut self.observed) {
            self.drop_carry(&key);
            if self.absent.contains(&key) {
                continue;
            }
            let Some(back) = list.into_iter().next_back() else {
                continue;
            };
            if back.partitions.iter().all(|(_, id)| id.is_none()) {
                continue;
            }
            self.carry_ranges += back.ranges.len();
            self.era_carry.insert(key, back);
        }
        while self.era_carry.len() > self.limits.observed_keys
            || self.carry_ranges > self.limits.ranges
        {
            let Some((_, old)) = self.era_carry.pop_first() else {
                break;
            };
            self.carry_ranges -= old.ranges.len();
        }
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only:
    /// (router image_failed, faulted key count, faulted-overflow latch).
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn coverage_state_for_test(&self) -> (bool, usize, bool) {
        (
            self.image_failed,
            self.faulted.len(),
            self.faulted_overflowed,
        )
    }

    /// Apply the full current fault/sticky cells before routing. Required-hook
    /// health is audited by the Session owner; its failure calls
    /// `fail_image_coverage` and is never repaired by an ordinary era change.
    pub(crate) fn audit(&mut self, fault: u64, sticky: u64, misses: u64) -> Vec<(u64, Route)> {
        if self.authority_failed {
            return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
        }
        if fault > u64::from(u32::MAX) || fault < self.fault {
            self.authority_failed = true;
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.clear_carry();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            self.debug_check_absent_subset();
            return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
        }
        let mut resolved = Vec::new();
        if sticky != 0 && self.sticky == 0 {
            resolved.extend(self.fail_pending(|_| true, UnknownReason::Sticky));
        }
        self.sticky |= sticky;
        let fault_moved = fault != self.fault;
        let misses_moved = misses != self.misses;
        self.misses = misses;
        if fault_moved {
            let Some(next_fence) = self.fence.checked_add(1) else {
                self.authority_failed = true;
                #[cfg(test)]
                self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
                self.clear_observations();
                self.clear_carry();
                self.absent.clear();
                self.absence_overflowed = false;
                self.ranges = 0;
                resolved.extend(self.fail_pending(|_| true, UnknownReason::AuthorityExhausted));
                self.debug_check_absent_subset();
                return resolved;
            };
            self.fault = fault;
            self.fence = next_fence;
            self.miss_latched = false;
            self.counters.eras = self.counters.eras.saturating_add(1);
            if std::mem::take(&mut self.miss_era_pending) {
                // Diagnostic-only (scope round): the fault moved for hook
                // misses only. Instrumentation only, never authority.
                self.counters.skip_eras = self.counters.skip_eras.saturating_add(1);
                self.carry_observations();
            } else {
                self.clear_carry();
            }
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            resolved.extend(self.fail_pending(|_| true, UnknownReason::FaultEra));
        } else if misses_moved {
            // Legacy scalar backstop only: production uses complete same-object
            // Session health, and permanently fails on any required hook miss.
            self.miss_latched = true;
            self.counters.eras = self.counters.eras.saturating_add(1);
            self.counters.miss_eras = self.counters.miss_eras.saturating_add(1);
            self.clear_carry();
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            resolved.extend(self.fail_pending(|_| true, UnknownReason::FaultEra));
        }
        self.miss_era_pending = false;
        self.debug_check_absent_subset();
        resolved
    }

    pub(crate) fn fail_image_coverage(&mut self) -> Vec<(u64, Route)> {
        self.image_failed = true;
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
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
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
        self.fail_pending(|_| true, UnknownReason::CoverageFault)
    }

    pub(crate) fn refuse_exhaustion(&mut self) -> Vec<(u64, Route)> {
        self.authority_failed = true;
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
        self.fail_pending(|_| true, UnknownReason::AuthorityExhausted)
    }
}
