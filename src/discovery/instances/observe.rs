//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/instances.rs

use super::*;

pub(super) fn stamp_file(facts: &CallFacts) -> Option<u32> {
    u32::from(facts.entry.file_slot_plus1).checked_sub(1)
}

/// Makes room for `key` in a bounded key set, smallest first. A key already
/// present needs no room. Returns the greatest key evicted and how many went.
pub(super) fn evict_for_insert<K: Ord>(
    set: &mut BTreeSet<K>,
    key: &K,
    limit: usize,
) -> Option<(K, u64)> {
    let mut evicted = None;
    let mut count = 0;
    while set.len() >= limit && !set.contains(key) {
        let Some(first) = set.pop_first() else {
            break;
        };
        // Pops run smallest-first, so the last pop is the greatest evicted.
        count += 1;
        evicted = Some((first, count));
    }
    evicted
}

impl InstanceRouter {
    pub(crate) fn ranges_retained(&self) -> usize {
        self.observations.ranges()
    }

    /// Retained observed keys and the hook-miss carry (keys, ranges).
    #[cfg(test)]
    pub(crate) fn retained_keys_and_carry(&self) -> (usize, usize, usize) {
        (
            self.observations.key_count(),
            self.observations.carry_count(),
            self.observations.carry_ranges(),
        )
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
        self.observations
            .newest(&(image.into(), file))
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
            || !self.standing.accepts_scan(fence, epochs.fault)
            || self.image_retired(image)
            || self.standing.is_discredited(&(image, file))
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return BirthPartitionStanding::Broken;
        }
        let Some(current) = self.observations.newest(&(image, file)) else {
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
        self.observations
            .newest(&(image, file))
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
            || !self.standing.accepts_scan(fence, epochs.fault)
            || self.image_retired(image)
            || self.standing.is_discredited(&(image, file))
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return false;
        }
        self.observations
            .newest(&(image, file))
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

    /// What the newest scan of this key proved, while it still stands: its
    /// epochs, the current fence and the instances it found.
    pub(crate) fn standing_partition(
        &self,
        image: ImageIdentity,
        file: u32,
    ) -> Option<(CompleteEpochs, u64, Vec<InstanceId>)> {
        let newest = self.observations.newest(&(image.into(), file))?;
        let epochs = CompleteEpochs {
            local: newest.epochs.local,
            global: newest.epochs.global,
            fault: newest.epochs.fault,
            sticky: 0,
            record_flags: 0,
        };
        let ids: Vec<_> = newest.partitions.iter().filter_map(|(_, id)| *id).collect();
        let fence = self.standing.fence();
        self.current_partition_matches(self.domain, image, file, epochs, fence, &ids)
            .then_some((epochs, fence, ids))
    }

    /// Drains the identities newly qualified since the last drain. Draining
    /// reports the qualification; it never clears the sticky entry taint.
    pub(crate) fn take_reload_not_excluded(&mut self) -> Vec<ReloadNotExcluded> {
        self.observations.take_reload_not_excluded()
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
        let list = self.observations.of(&key);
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
            .observations
            .carried(&key)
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
            self.observations.take_carried(&(key, file));
        }
        if RetirementLedger::index(key.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.image_retired(key)
            || self.standing.is_discredited(&(key, file))
        {
            return;
        }
        if !self.observations.proved_absent((key, file)) {
            self.counts.absence_dropped();
        }
    }

    /// Whether the newest look at this process found the module unmapped.
    pub(crate) fn proven_absent(&self, image: ImageIdentity, file: u32) -> bool {
        (self.observations).is_absent(&(ImageKey::from(image), file))
    }

    /// Records the scan pass's `INSTANCE_COUNT.storage_null` counter. The
    /// capture loop calls this once per pass; a global-only advance
    /// observed after the counter moved mints instead of continuing (fail
    /// closed on a possibly unattributed mapping change). `None` keeps
    /// the legacy rule for backends that cannot read the counter.
    pub(crate) fn note_storage_null(&mut self, snapshot: Option<u64>) {
        self.observations.scan_pass_read_storage(snapshot);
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
        if !self
            .standing
            .accepts_scan(observation.fence, observation.reading.fault)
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
            let audited = self.standing.audit_sticky(observation.reading.sticky);
            let resolved = self.apply_audit(audited);
            return (ObserveOutcome::StaleEra, resolved);
        }
        self.counts.observation();
        let storage_snapshot = self.observations.storage_snapshot();
        let epochs = EpochKey::of(&observation.reading);
        let key = (image, file);
        if self.standing.is_discredited(&key) {
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        if self.standing.forgot_a_discredited_key() && !self.observations.holds(&key) {
            // P2-1: a tombstone was evicted, so this unknown key may be a
            // discredited one: refuse, never accept as a new incarnation.
            // Keys with a retained observation keep continuity below.
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        let existing = self
            .observations
            .of(&key)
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
                    // Capacity pressure may evict a discredited key the
                    // router can then no longer name: the standing refuses
                    // every unknown key from there on (fail closed;
                    // retained keys keep continuity).
                    let evicted = self.standing.discredit(key);
                    self.counts.coverage_fault(evicted);
                    self.retries.disarm(&key);
                    self.observations.drop_key(&key);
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
                self.observations.end_absence(&key);
                self.observations.seen_again(&key, epochs);
                self.counts.continued();
                self.continued_outcome(key)
            }
            None => {
                // The first re-proof of this key in a later hook-miss era
                // consumes its carried observation whether or not it
                // matches. Carried entries count against the same private
                // range limit as live ones and give way first.
                let carried = if self.observations.holds(&key) {
                    None
                } else {
                    self.observations.take_carried(&key)
                };
                if !self.observations.fits(observation.ranges.len()) {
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
                let broken = self.observations.end_absence(&key);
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
                    self.counts.continued_across_miss_era();
                    if !previous.continued_across_miss {
                        self.observations.reload_possible(key, &previous.partitions);
                    }
                    self.make_room_for(key);
                    // A reuse that also crosses a global-epoch move carries
                    // the global taint, as a global-only continuation does.
                    let across_global =
                        previous.continued_across_global || previous.epochs.global != epochs.global;
                    self.observations.record(
                        key,
                        Observed {
                            epochs,
                            ranges: observation.ranges,
                            partitions: previous.partitions,
                            storage_seen: storage_snapshot,
                            continued_across_global: across_global,
                            continued_across_miss: true,
                        },
                    );
                    let resolved = self.resolve_pending(image, file);
                    let outcome = self.continued_outcome((image, file));
                    return (outcome, resolved);
                }
                let mut continued = self
                    .observations
                    .newest(&key)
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
                if continued.is_some() && self.observations.take_dropped_absence() {
                    // The flag table dropped a proven absence earlier, so
                    // some key's break is missing: split (mint) instead of
                    // joining, and consume the latch so one dropped flag
                    // costs at most one spurious split. Observations that
                    // mint for their own reasons leave the latch set.
                    continued = None;
                }
                if let Some((partitions, back_tainted, back_miss)) = continued {
                    self.counts.continued_across_global();
                    if !back_tainted {
                        // First tainted continuation of this identity: queue
                        // it once for the disclosure drain. Later
                        // continuations inherit the taint without re-queueing.
                        self.observations.reload_possible(key, &partitions);
                    }
                    self.observations.record(
                        key,
                        Observed {
                            epochs,
                            ranges: observation.ranges,
                            partitions,
                            storage_seen: storage_snapshot,
                            continued_across_global: true,
                            continued_across_miss: back_miss,
                        },
                    );
                    self.continued_outcome(key)
                } else {
                    let partitions = observation
                        .ranges
                        .iter()
                        .filter(|range| range.file_offset == 0)
                        .map(|range| (Base(range.start), self.observations.mint()))
                        .collect();
                    self.make_room_for(key);
                    let retained = self.observations.record(
                        key,
                        Observed {
                            epochs,
                            ranges: observation.ranges,
                            partitions,
                            storage_seen: storage_snapshot,
                            continued_across_global: false,
                            continued_across_miss: false,
                        },
                    );
                    let first_sighting = retained == 1;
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
        self.observations
            .newest(&(ImageKey::from(image), file))
            .and_then(|back| back.storage_seen)
    }
}
