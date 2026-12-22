//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

pub(super) fn stamp_file(facts: &CallFacts) -> Option<u32> {
    u32::from(facts.entry.file_slot_plus1).checked_sub(1)
}

/// Makes room for `key` in a bounded key set: evicts the smallest key first
/// with a saturating counter. A key already present needs no room.
pub(super) fn evict_for_insert<K: Ord + Clone>(
    set: &mut BTreeSet<K>,
    key: &K,
    limit: usize,
    evictions: &mut u64,
) -> Option<K> {
    let mut evicted = None;
    while set.len() >= limit && !set.contains(key) {
        let Some(first) = set.pop_first() else {
            break;
        };
        // Pops run smallest-first, so the last pop is the greatest evicted.
        evicted = Some(first);
        *evictions = evictions.saturating_add(1);
    }
    evicted
}

impl InstanceRouter {
    pub(crate) fn ranges_retained(&self) -> usize {
        self.ranges
    }

    /// Retained observed keys and the hook-miss carry (keys, ranges).
    #[cfg(test)]
    pub(crate) fn retained_keys_and_carry(&self) -> (usize, usize, usize) {
        (self.observed.len(), self.era_carry.len(), self.carry_ranges)
    }

    /// Current partition IDs only, for the owning adapter's exact prior-ID
    /// retirement output. Older observations remain valid historical joins.
    pub(crate) fn current_instances(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
    ) -> Vec<InstanceId> {
        if domain != self.domain {
            return Vec::new();
        }
        self.observed
            .get(&(image.into(), file))
            .and_then(|list| list.back())
            .map(|observation| {
                #[cfg(test)]
                self.meter_router_visits(observation.partitions.len());
                observation
                    .partitions
                    .iter()
                    .filter_map(|(_, id)| *id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Standing of a retained birth receipt against the current
    /// partition: still newest, moved on with the same instance, or
    /// broken with it. Registration keeps demanding
    /// [`Self::current_partition_matches`]; a retained seal take
    /// validates a `Continuous` receipt against current truth
    /// instead of failing the stale receipt forever.
    pub(crate) fn birth_partition_standing(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
        epochs: CompleteEpochs,
        fence: u64,
        ids: &[InstanceId],
    ) -> BirthPartitionStanding {
        let image = ImageKey::from(image);
        if domain != self.domain
            || RetirementLedger::index(image.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || self.miss_latched
            || self.image_retired(image)
            || self.faulted.contains(&(image, file))
            || fence != self.fence
            || epochs.fault != self.fault
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return BirthPartitionStanding::Broken;
        }
        let Some(current) = self
            .observed
            .get(&(image, file))
            .and_then(|list| list.back())
        else {
            return BirthPartitionStanding::Broken;
        };
        if !current
            .partitions
            .iter()
            .filter_map(|(_, id)| *id)
            .eq(ids.iter().copied())
        {
            // New partitions minted past the birth (a remap, reload,
            // exec or new incarnation): the birth's instance is gone.
            return BirthPartitionStanding::Broken;
        }
        if current.epochs
            == (EpochKey {
                local: epochs.local,
                global: epochs.global,
                fault: epochs.fault,
            })
        {
            return BirthPartitionStanding::Current;
        }
        // Same instance at newer epochs (unattributable global churn
        // the router already disclosed as reload-not-excluded where
        // tainted): the take validates against current truth. A
        // same-triple refresh that merely preserved taint still
        // matches above, so only a genuine advance lands here.
        BirthPartitionStanding::Continuous {
            epochs: CompleteEpochs {
                local: current.epochs.local,
                global: current.epochs.global,
                fault: current.epochs.fault,
                sticky: 0,
                record_flags: 0,
            },
        }
    }

    /// Global/miss taint of the newest observation for one key,
    /// for take-twin setup assertions. `None` without an
    /// observation or for a foreign domain.
    #[cfg(test)]
    pub(crate) fn partition_back_taint(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
    ) -> Option<(bool, bool)> {
        if domain != self.domain {
            return None;
        }
        let image = ImageKey::from(image);
        self.observed
            .get(&(image, file))
            .and_then(|list| list.back())
            .map(|back| (back.continued_across_global, back.continued_across_miss))
    }

    /// Registration needs the newest exact accepted observation. Historical
    /// epoch keys remain usable for call history, never for this authority.
    pub(crate) fn current_partition_matches(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
        epochs: CompleteEpochs,
        fence: u64,
        ids: &[InstanceId],
    ) -> bool {
        let image = ImageKey::from(image);
        if domain != self.domain
            || RetirementLedger::index(image.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || self.miss_latched
            || self.image_retired(image)
            || self.faulted.contains(&(image, file))
            || fence != self.fence
            || epochs.fault != self.fault
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return false;
        }
        self.observed
            .get(&(image, file))
            .and_then(|list| list.back())
            .is_some_and(|current| {
                current.epochs
                    == EpochKey {
                        local: epochs.local,
                        global: epochs.global,
                        fault: epochs.fault,
                    }
                    && current
                        .partitions
                        .iter()
                        .filter_map(|(_, id)| *id)
                        .eq(ids.iter().copied())
            })
    }

    /// Drains the identities newly qualified since the last drain. Draining
    /// reports the qualification; it never clears the sticky entry taint.
    pub(crate) fn take_reload_not_excluded(&mut self) -> Vec<ReloadNotExcluded> {
        std::mem::take(&mut self.reload_not_excluded)
    }

    /// Records one stable observation and resolves pending calls that it
    /// decides. Same epochs + no new range = continuity; a new triple
    /// needs an unchanged mapping, an unchanged local epoch and no
    /// proven absence since, else it mints.
    pub(crate) fn observe(&mut self, proof: ImageScanProof) -> (ObserveOutcome, Vec<(u64, Route)>) {
        if proof.domain() != self.domain {
            return (ObserveOutcome::ForeignDomain, Vec::new());
        }
        let image = ImageKey::from(proof.image());
        let epochs = proof.epochs();
        self.observe_reading(
            image,
            StableObservation {
                file_slot: proof.file_slot(),
                reading: EpochReading {
                    cookie: proof.image().task_cookie,
                    local: epochs.local,
                    record_flags: epochs.record_flags,
                    global: epochs.global,
                    fault: epochs.fault,
                    sticky: epochs.sticky,
                },
                ranges: proof.ranges().to_vec(),
                fence: proof.fence(),
            },
        )
    }

    /// An upper bound on the elementary work (entries visited or
    /// compared) one [`Self::observe`] of `proof` does against the
    /// router as it stands: the epoch-list search, the appeared-range
    /// check, the mapping comparisons (sort and merge) against the back
    /// and carried observations, the partition mint, and every pending
    /// row's visit plus, for a matching row, its routing decision
    /// (lookups, epoch search, range and partition scans). Frees are
    /// not counted. A caller that pays this before observing has paid
    /// for every comparison the observation and its joins can make.
    pub(crate) fn observe_work_bound(&self, proof: &ImageScanProof) -> usize {
        let key = (ImageKey::from(proof.image()), proof.file_slot());
        let fresh = proof.ranges().len();
        let list = self.observed.get(&key);
        let entries = list.map_or(0, VecDeque::len);
        let widest = list
            .into_iter()
            .flatten()
            .map(|observed| observed.ranges.len() + observed.partitions.len())
            .max()
            .unwrap_or(0)
            // The new observation's own ranges and partitions.
            .max(fresh.saturating_mul(2));
        let back = list
            .and_then(VecDeque::back)
            .map_or(0, |observed| observed.ranges.len());
        let carried = self
            .era_carry
            .get(&key)
            .map_or(0, |observed| observed.ranges.len());
        let log = |n: usize| n.max(2).ilog2() as usize;
        let sort = |n: usize| n.saturating_mul(2 + log(n));
        // Fixed-cost lookups (sets and maps of bounded size) per decision.
        const LOOKUPS: usize = 8;
        let observation = LOOKUPS
            .saturating_add(entries)
            .saturating_add(fresh.saturating_mul(2 + log(widest)))
            .saturating_add(sort(back.saturating_add(fresh)))
            .saturating_add(sort(carried.saturating_add(fresh)))
            .saturating_add(fresh.saturating_mul(2));
        let route = LOOKUPS.saturating_add(entries).saturating_add(widest);
        observation.saturating_add(self.routing.waiting().saturating_mul(route))
    }

    #[cfg(test)]
    pub(crate) fn observe_legacy(
        &mut self,
        observation: StableObservation,
    ) -> (ObserveOutcome, Vec<(u64, Route)>) {
        let image = ImageKey {
            cookie: observation.reading.cookie,
            exec: 0,
        };
        self.observe_reading(image, observation)
    }

    /// Record that a scan proved the module unmapped for this (image,
    /// file) key. The next observation for the key mints instead of
    /// continuing, even over an unchanged mapping with an unchanged
    /// local epoch — except a mapped scan at unchanged epochs, which
    /// closes the window without minting (identical stamps could not
    /// route calls apart). Retired, faulted, invalid and never-observed
    /// keys are ignored: they hold no continuity to break. Flags record
    /// only for observed keys under the same cap, so the flag table
    /// cannot overflow; the full-table latch below stays as an
    /// unreachable backstop. Never allocates past the cap.
    pub(crate) fn note_proven_absence(&mut self, image: ImageIdentity, file: u32) {
        let key = ImageKey::from(image);
        if RetirementLedger::index(key.cookie).is_some() && file < instance::FILE_SLOTS {
            // A proven absence ends the carried load too: a later re-proof
            // mints, as it would within one era.
            self.drop_carry(&(key, file));
        }
        if RetirementLedger::index(key.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.image_retired(key)
            || self.faulted.contains(&(key, file))
            || !self.observed.contains_key(&(key, file))
        {
            return;
        }
        if self.absent.contains(&(key, file)) {
            return;
        }
        if self.absent.len() < self.limits.observed_keys {
            self.absent.insert((key, file));
        } else {
            self.absence_overflowed = true;
            self.counters.absence_overflows = self.counters.absence_overflows.saturating_add(1);
        }
        self.debug_check_absent_subset();
    }

    /// Debug-only subset check: every flagged key holds a retained
    /// observation. Both sets share the `observed_keys` cap, so the
    /// flag table cannot overflow while this holds.
    pub(super) fn debug_check_absent_subset(&self) {
        debug_assert!(
            self.absent
                .iter()
                .all(|key| self.observed.contains_key(key)),
            "absence flags stay a subset of observed keys"
        );
    }

    /// Records the scan pass's `INSTANCE_COUNT.storage_null` counter. The
    /// capture loop calls this once per pass; a global-only advance
    /// observed after the counter moved mints instead of continuing (fail
    /// closed on a possibly unattributed mapping change). `None` keeps
    /// the legacy rule for backends that cannot read the counter.
    pub(crate) fn note_storage_null(&mut self, snapshot: Option<u64>) {
        self.storage_snapshot = snapshot;
    }

    fn observe_reading(
        &mut self,
        image: ImageKey,
        observation: StableObservation,
    ) -> (ObserveOutcome, Vec<(u64, Route)>) {
        let file = observation.file_slot;
        if RetirementLedger::index(image.cookie).is_none() || file >= instance::FILE_SLOTS {
            return (ObserveOutcome::InvalidImage, Vec::new());
        }
        if self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || observation.fence != self.fence
            || observation.reading.fault != self.fault
            || self.miss_latched
        {
            return (ObserveOutcome::StaleEra, Vec::new());
        }
        if self.image_retired(image) {
            return (ObserveOutcome::Retired, Vec::new());
        }
        if [
            observation.reading.local,
            observation.reading.global,
            observation.reading.fault,
        ]
        .into_iter()
        .any(|value| value > u64::from(u32::MAX))
            || observation.reading.record_flags != 0
        {
            return (ObserveOutcome::StaleEra, Vec::new());
        }
        if observation.reading.sticky != 0 {
            let resolved = self.audit(self.fault, observation.reading.sticky, self.misses);
            return (ObserveOutcome::StaleEra, resolved);
        }
        self.counters.observations += 1;
        let storage_snapshot = self.storage_snapshot;
        let epochs = EpochKey::of(&observation.reading);
        let key = (image, file);
        if self.faulted.contains(&key) {
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        if self.faulted_overflowed && !self.observed.contains_key(&key) {
            // P2-1: a tombstone was evicted, so this unknown key may be a
            // discredited one: refuse, never accept as a new incarnation.
            // Keys with a retained observation keep continuity below.
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        let existing = self
            .observed
            .get(&key)
            .and_then(|list| list.iter().find(|o| o.epochs == epochs))
            .map(|o| o.ranges.clone());
        let outcome = match existing {
            Some(ranges) => {
                // Ranges may only disappear at unchanged epochs (teardown at
                // exec/exit is not bumped); one that appears is a hook gap.
                let appeared = observation
                    .ranges
                    .iter()
                    .any(|range| ranges.binary_search(range).is_err());
                if appeared {
                    self.counters.coverage_faults += 1;
                    let evictions = self.counters.faulted_evictions;
                    let _ = evict_for_insert(
                        &mut self.faulted,
                        &key,
                        self.limits.faulted_keys,
                        &mut self.counters.faulted_evictions,
                    );
                    if self.counters.faulted_evictions != evictions {
                        // P2-1: capacity pressure evicted a discredited key
                        // the router can no longer name: latch refusal for
                        // every unknown key (fail closed; retained keys
                        // keep continuity). Capture-sticky, like the faults.
                        self.faulted_overflowed = true;
                    }
                    self.faulted.insert(key);
                    self.absent.remove(&key);
                    self.retries.disarm(&key);
                    if let Some(list) = self.observed.remove(&key) {
                        self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
                    }
                    self.debug_check_absent_subset();
                    let resolved = self.fail_pending(
                        |call| {
                            ImageKey::from(call.facts.image) == image
                                && stamp_file(&call.facts) == Some(file)
                        },
                        UnknownReason::CoverageFault,
                    );
                    return (ObserveOutcome::CoverageFault, resolved);
                }
                // A mapped scan at unchanged epochs closes an absence
                // window without minting: at identical stamps a mint could
                // not route calls apart (the router joins the first match),
                // so continuing is the only useful behavior.
                self.absent.remove(&key);
                // The scan re-observed these epochs now: refresh the
                // entry's storage reference, so only a LATER counter
                // move breaks continuity.
                if let Some(list) = self.observed.get_mut(&key)
                    && let Some(found) = list.iter_mut().find(|o| o.epochs == epochs)
                {
                    found.storage_seen = storage_snapshot;
                }
                self.counters.continued += 1;
                self.continued_outcome(key)
            }
            None => {
                // The first re-proof of this key in a later hook-miss era
                // consumes its carried observation whether or not it
                // matches. Carried entries count against the same private
                // range limit as live ones and give way first.
                let carried = if self.observed.contains_key(&key) {
                    None
                } else {
                    self.drop_carry(&key)
                };
                while self.ranges + self.carry_ranges + observation.ranges.len()
                    > self.limits.ranges
                    && self.evict_one_carry()
                {}
                if self.ranges + observation.ranges.len() > self.limits.ranges {
                    let resolved = self.fail_pending(
                        |call| {
                            ImageKey::from(call.facts.image) == image
                                && stamp_file(&call.facts) == Some(file)
                                && epochs.matches(&call.facts.entry)
                        },
                        UnknownReason::RangeCapacity,
                    );
                    return (ObserveOutcome::RangeCapacity, resolved);
                }
                // A new epoch triple continues the current partitions only
                // when the mapping is unchanged AND the process's own epoch
                // is unchanged: unattributable global churn is not a reload,
                // but a local move means the witness saw this process change
                // its mapping, so it always mints. A scan that proved the
                // module unmapped since (a recorded absence for this key)
                // also mints: the mapping may have been reloaded between
                // the scans. So does a move of the witness's storage_null
                // counter since the key's last observation: an unattributed
                // hook event may hide a real mapping change behind the
                // unchanged epochs. The merged comparison below folds
                // split/merge artifacts; a real remap, unmap, permission
                // change, exec or new incarnation still mints.
                let broken = self.absent.remove(&key);
                // A load whose ranges and local epoch match the carried
                // observation reuses its instance (and registry row), so a
                // miss storm never uses up the instance ceiling. A
                // same-address reload hidden inside the miss merges into
                // that row, which is why it is disclosed as uncertain. A
                // storage_null move since the carried observation is an
                // unattributed hook event that is not the miss: it mints,
                // as it does within one era.
                if let Some(previous) = carried.filter(|previous| {
                    !broken
                        && !storage_moved_since(storage_snapshot, previous.storage_seen)
                        && previous.epochs.local == epochs.local
                        && same_mapping(&previous.ranges, &observation.ranges)
                }) {
                    self.counters.continued += 1;
                    self.counters.continued_across_miss_era =
                        self.counters.continued_across_miss_era.saturating_add(1);
                    if !previous.continued_across_miss {
                        let ids: Vec<InstanceId> = previous
                            .partitions
                            .iter()
                            .filter_map(|(_, id)| *id)
                            .collect();
                        if !ids.is_empty() {
                            self.reload_not_excluded.push(ReloadNotExcluded {
                                image: ImageIdentity {
                                    task_cookie: image.cookie,
                                    exec_id: image.exec,
                                },
                                file_slot: file,
                                ids,
                            });
                        }
                    }
                    self.make_room_for(key);
                    self.ranges += observation.ranges.len();
                    // A reuse that also crosses a global-epoch move carries
                    // the global taint, as a global-only continuation does.
                    let across_global =
                        previous.continued_across_global || previous.epochs.global != epochs.global;
                    self.observed.entry(key).or_default().push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions: previous.partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: across_global,
                        continued_across_miss: true,
                    });
                    let resolved = self.resolve_pending(image, file);
                    let outcome = self.continued_outcome((image, file));
                    return (outcome, resolved);
                }
                let mut continued = self
                    .observed
                    .get(&key)
                    .and_then(|list| list.back())
                    .filter(|current| {
                        // The triple is new against every retained entry
                        // while local matches the back and fault matches
                        // the era, so the back's global necessarily moved:
                        // the comparison below names the arm global-only.
                        !broken
                            && !storage_moved_since(storage_snapshot, current.storage_seen)
                            && current.epochs.local == epochs.local
                            && current.epochs.global != epochs.global
                            && same_mapping(&current.ranges, &observation.ranges)
                    })
                    .map(|current| {
                        (
                            current.partitions.clone(),
                            current.continued_across_global,
                            current.continued_across_miss,
                        )
                    });
                if continued.is_some() && self.absence_overflowed {
                    // The flag table dropped a proven absence earlier, so
                    // some key's break is missing: split (mint) instead of
                    // joining, and consume the latch so one dropped flag
                    // costs at most one spurious split. Observations that
                    // mint for their own reasons leave the latch set.
                    self.absence_overflowed = false;
                    continued = None;
                }
                if let Some((partitions, back_tainted, back_miss)) = continued {
                    self.counters.continued += 1;
                    self.counters.continued_across_global =
                        self.counters.continued_across_global.saturating_add(1);
                    if !back_tainted {
                        // First tainted continuation of this identity: queue
                        // it once for the disclosure drain. Later
                        // continuations inherit the taint without re-queueing.
                        let ids: Vec<InstanceId> =
                            partitions.iter().filter_map(|(_, id)| *id).collect();
                        if !ids.is_empty() {
                            self.reload_not_excluded.push(ReloadNotExcluded {
                                image: ImageIdentity {
                                    task_cookie: image.cookie,
                                    exec_id: image.exec,
                                },
                                file_slot: file,
                                ids,
                            });
                        }
                    }
                    self.ranges += observation.ranges.len();
                    let list = self.observed.entry(key).or_default();
                    list.push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: true,
                        continued_across_miss: back_miss,
                    });
                    while list.len() > KEYS_PER_PROCESS_FILE {
                        if let Some(old) = list.pop_front() {
                            self.ranges -= old.ranges.len();
                        }
                    }
                    self.continued_outcome(key)
                } else {
                    let partitions = observation
                        .ranges
                        .iter()
                        .filter(|range| range.file_offset == 0)
                        .map(|range| (Base(range.start), self.mint()))
                        .collect();
                    self.ranges += observation.ranges.len();
                    self.make_room_for(key);
                    self.debug_check_absent_subset();
                    let list = self.observed.entry(key).or_default();
                    list.push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: false,
                        continued_across_miss: false,
                    });
                    while list.len() > KEYS_PER_PROCESS_FILE {
                        if let Some(old) = list.pop_front() {
                            self.ranges -= old.ranges.len();
                        }
                    }
                    let first_sighting = list.len() == 1;
                    if first_sighting {
                        self.leave_sighted_retry_to_open_walk(key);
                    }
                    self.arm_birth_retry(key);
                    ObserveOutcome::New
                }
            }
        };
        let resolved = self.resolve_pending(image, file);
        (outcome, resolved)
    }

    /// The newest observation's recorded storage snapshot for one key, if
    /// the key holds any observation. Test seam for the Q1(b) reference.
    #[cfg(test)]
    pub(crate) fn storage_seen_for(&self, image: ImageIdentity, file: u32) -> Option<u64> {
        self.observed
            .get(&(ImageKey::from(image), file))
            .and_then(|list| list.back())
            .and_then(|back| back.storage_seen)
    }

    pub(super) fn mint(&mut self) -> Option<InstanceId> {
        if self.minted >= self.limits.instances || self.next_id == 0 {
            return None;
        }
        let id = InstanceId(self.next_id);
        self.next_id = self.next_id.checked_add(1)?;
        self.minted += 1;
        Some(id)
    }
}
