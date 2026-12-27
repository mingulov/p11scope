//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/instances.rs
//!
//! What scans have seen of each watched file in each image: the retained
//! observations, the proven absences between them, and the instances minted
//! from them.

use super::*;

owned_state! {
    /// Retained observations and everything that must change with them.
    pub(crate) struct Observations {
        limits: RouterLimits,
        /// (full image, file slot) -> retained observations, oldest first.
        observed: BTreeMap<(ImageKey, u32), VecDeque<Observed>>,
        /// Ranges held by `observed`.
        ranges: usize,
        next_id: u64,
        minted: usize,
        /// The newest observation of each key from before the last hook-miss
        /// eras, for the first re-proof in a later era: a matching load and
        /// local epoch reuse its instance instead of minting, so IDs stay
        /// bounded by distinct loads, not by eras. Bounded by the same
        /// observed-key and range ceilings as `observed`; any non-miss era,
        /// coverage failure, proven absence or retirement drops it.
        era_carry: BTreeMap<(ImageKey, u32), Observed>,
        carry_ranges: usize,
        /// Keys whose latest scan proved the module unmapped, always a
        /// subset of `observed`. The flag breaks continuity: the next
        /// observation for the key mints instead of continuing, even over
        /// an unchanged mapping with an unchanged local epoch. Any
        /// successful observation for the key consumes the flag; retained
        /// observations stay, so late calls stamped at the old epochs still
        /// join the old ID.
        absent: BTreeSet<(ImageKey, u32)>,
        /// Backstop for a proven absence that could not be recorded because
        /// the flag table was full. Unreachable while the flags stay a
        /// subset of the observed keys under the same cap. If ever latched,
        /// the next observation that would otherwise continue mints instead
        /// and consumes the latch: a best-effort split that cannot name the
        /// dropped key. Same-epoch scans neither mint nor consume
        /// (identical stamps cannot route calls apart).
        absence_overflowed: bool,
        /// Exact current partitions lost at the actual observation eviction.
        /// Nonempty entries contain unique minted IDs, so the lifetime bound
        /// is MAX_INSTANCES even when an adapter has not drained them yet.
        losses: Vec<ObservationLoss>,
        /// Identities newly qualified by a continuation, drained by the
        /// owning adapter for the [`RELOAD_NOT_EXCLUDED_LABEL`] disclosure.
        /// Each identity is pushed once, so the queue shares the
        /// retained-history bound.
        reload_not_excluded: Vec<ReloadNotExcluded>,
        /// Current scan pass's `INSTANCE_COUNT.storage_null` snapshot, set
        /// by the capture loop once per pass. `None` (legacy backends never
        /// set it) keeps the legacy continuity rule.
        storage_snapshot: Option<u64>,
    }
}

/// The minted instances of one observation.
fn minted_ids(partitions: &[(Base, Option<InstanceId>)]) -> Vec<InstanceId> {
    partitions.iter().filter_map(|(_, id)| *id).collect()
}

fn held_ranges(list: &VecDeque<Observed>) -> usize {
    list.iter().map(|observed| observed.ranges.len()).sum()
}

impl Observations {
    pub(super) fn new(limits: RouterLimits) -> Self {
        Self {
            limits,
            observed: BTreeMap::new(),
            ranges: 0,
            next_id: 1,
            minted: 0,
            era_carry: BTreeMap::new(),
            carry_ranges: 0,
            absent: BTreeSet::new(),
            absence_overflowed: false,
            losses: Vec::new(),
            reload_not_excluded: Vec::new(),
            storage_snapshot: None,
        }
    }

    pub(super) fn holds(&self, key: &(ImageKey, u32)) -> bool {
        self.observed.contains_key(key)
    }

    /// One key's retained observations, oldest first; never empty.
    pub(super) fn of(&self, key: &(ImageKey, u32)) -> Option<&VecDeque<Observed>> {
        self.observed.get(key)
    }

    pub(super) fn newest(&self, key: &(ImageKey, u32)) -> Option<&Observed> {
        self.observed.get(key)?.back()
    }

    /// The carried observation a first re-proof of this key would consume.
    pub(super) fn carried(&self, key: &(ImageKey, u32)) -> Option<&Observed> {
        self.era_carry.get(key)
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &(ImageKey, u32)> {
        self.observed.keys()
    }

    /// The keys of one task that a scan ever proved. A key whose proof a
    /// skipped hook put in question is one of them: its load waits in the
    /// carry for the next scan.
    pub(super) fn proven_keys(&self, cookie: u64) -> BTreeSet<(ImageKey, u32)> {
        let first = (ImageKey { cookie, exec: 0 }, u32::MIN);
        let last = (
            ImageKey {
                cookie,
                exec: u64::MAX,
            },
            u32::MAX,
        );
        let observed = self.observed.range(first..=last).map(|(key, _)| *key);
        let carried = self.era_carry.range(first..=last).map(|(key, _)| *key);
        observed.chain(carried).collect()
    }

    /// One image's observed files from `first` to `last`, ascending.
    pub(super) fn files_between(
        &self,
        image: ImageKey,
        first: u32,
        last: u32,
    ) -> impl DoubleEndedIterator<Item = u32> {
        self.observed
            .range((image, first)..=(image, last))
            .map(|((_, file), _)| *file)
    }

    pub(super) fn key_count(&self) -> usize {
        self.observed.len()
    }

    pub(super) fn absence_count(&self) -> usize {
        self.absent.len()
    }

    pub(super) fn carry_count(&self) -> usize {
        self.era_carry.len()
    }

    #[cfg(test)]
    pub(super) fn carry_ranges(&self) -> usize {
        self.carry_ranges
    }

    pub(super) fn ranges(&self) -> usize {
        self.ranges
    }

    pub(super) fn minted(&self) -> usize {
        self.minted
    }

    pub(super) fn absence_overflowed(&self) -> bool {
        self.absence_overflowed
    }

    pub(super) fn storage_snapshot(&self) -> Option<u64> {
        self.storage_snapshot
    }

    pub(super) fn scan_pass_read_storage(&mut self, snapshot: Option<u64>) {
        self.storage_snapshot = snapshot;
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

    /// Record one observation of `key`, dropping its oldest past the
    /// per-key depth. Returns how many the key now holds.
    pub(super) fn record(&mut self, key: (ImageKey, u32), observation: Observed) -> usize {
        self.ranges += observation.ranges.len();
        let list = self.observed.entry(key).or_default();
        list.push_back(observation);
        while list.len() > KEYS_PER_PROCESS_FILE {
            if let Some(old) = list.pop_front() {
                self.ranges -= old.ranges.len();
            }
        }
        list.len()
    }

    /// The same epochs were observed again now: refresh the entry's storage
    /// reference, so only a LATER counter move breaks continuity.
    pub(super) fn seen_again(&mut self, key: &(ImageKey, u32), epochs: EpochKey) {
        let snapshot = self.storage_snapshot;
        if let Some(list) = self.observed.get_mut(key)
            && let Some(found) = list.iter_mut().find(|o| o.epochs == epochs)
        {
            found.storage_seen = snapshot;
        }
    }

    /// The key's observations end, with the absence flag that qualified
    /// them. Nobody lost an instance: the caller says why it ended.
    pub(super) fn drop_key(&mut self, key: &(ImageKey, u32)) -> Option<VecDeque<Observed>> {
        self.absent.remove(key);
        let dropped = self.observed.remove(key)?;
        self.ranges -= held_ranges(&dropped);
        Some(dropped)
    }

    /// Evict one key and report its current instances as lost. Returns how
    /// many partitions were named.
    pub(super) fn evict(&mut self, key: &(ImageKey, u32)) -> usize {
        let Some(newest) = self
            .drop_key(key)
            .and_then(|mut evicted| evicted.pop_back())
        else {
            return 0;
        };
        let ids = minted_ids(&newest.partitions);
        if !ids.is_empty() {
            self.losses.push(ObservationLoss {
                image: ImageIdentity {
                    task_cookie: key.0.cookie,
                    exec_id: key.0.exec,
                },
                file_slot: key.1,
                ids,
            });
        }
        newest.partitions.len()
    }

    /// Makes room for one more observed key under `observed_keys`, which
    /// live and carried keys share: carried entries go first, then the
    /// oldest live key (its late calls degrade, its IDs are reported).
    /// Returns the live keys evicted.
    pub(super) fn make_room_for(&mut self, key: (ImageKey, u32)) -> Vec<(ImageKey, u32)> {
        let mut evicted = Vec::new();
        while self.observed.len() + self.era_carry.len() >= self.limits.observed_keys
            && !self.observed.contains_key(&key)
        {
            if self.evict_one_carry() {
                continue;
            }
            let Some(oldest) = self.observed.keys().next().copied() else {
                break;
            };
            self.evict(&oldest);
            evicted.push(oldest);
        }
        evicted
    }

    /// Whether `extra` more ranges fit the private range limit. Carried
    /// entries count against it like live ones and give way first.
    pub(super) fn fits(&mut self, extra: usize) -> bool {
        while self.ranges + self.carry_ranges + extra > self.limits.ranges && self.evict_one_carry()
        {
        }
        self.ranges + extra <= self.limits.ranges
    }

    /// Every observation and absence ends; carried entries stay. Returns
    /// the keys that were observed.
    pub(super) fn clear(&mut self) -> Vec<(ImageKey, u32)> {
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        std::mem::take(&mut self.observed).into_keys().collect()
    }

    /// Moves the newest observation of every key with a minted instance
    /// into the carry (newer eras replace older carries), dropping keys
    /// whose latest scan proved the module unmapped, then bounds it.
    pub(super) fn carry_into_next_era(&mut self) {
        self.ranges = 0;
        for (key, list) in std::mem::take(&mut self.observed) {
            self.take_carried(&key);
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
        self.absent.clear();
        while self.era_carry.len() > self.limits.observed_keys
            || self.carry_ranges > self.limits.ranges
        {
            if !self.evict_one_carry() {
                break;
            }
        }
    }

    pub(super) fn take_carried(&mut self, key: &(ImageKey, u32)) -> Option<Observed> {
        let old = self.era_carry.remove(key)?;
        self.carry_ranges -= old.ranges.len();
        Some(old)
    }

    pub(super) fn clear_carry(&mut self) {
        self.era_carry.clear();
        self.carry_ranges = 0;
    }

    /// Evicts the first carried entry; false when the carry is empty.
    fn evict_one_carry(&mut self) -> bool {
        let Some((_, old)) = self.era_carry.pop_first() else {
            return false;
        };
        self.carry_ranges -= old.ranges.len();
        true
    }

    /// A scan proved the module unmapped for this key. Never-observed keys
    /// hold no continuity to break. False when the flag table was full.
    pub(super) fn proved_absent(&mut self, key: (ImageKey, u32)) -> bool {
        if !self.observed.contains_key(&key) || self.absent.contains(&key) {
            return true;
        }
        if self.absent.len() >= self.limits.observed_keys {
            self.absence_overflowed = true;
            return false;
        }
        self.absent.insert(key);
        true
    }

    pub(super) fn is_absent(&self, key: &(ImageKey, u32)) -> bool {
        self.absent.contains(key)
    }

    /// The module is mapped again: whether it was proven absent since the
    /// key's last observation.
    pub(super) fn end_absence(&mut self, key: &(ImageKey, u32)) -> bool {
        self.absent.remove(key)
    }

    /// The flag table dropped a proven absence earlier, so some key's break
    /// is missing. Consumed: one dropped flag costs at most one split.
    pub(super) fn take_dropped_absence(&mut self) -> bool {
        std::mem::take(&mut self.absence_overflowed)
    }

    /// These partitions continue although a reload is not excluded.
    pub(super) fn reload_possible(
        &mut self,
        key: (ImageKey, u32),
        partitions: &[(Base, Option<InstanceId>)],
    ) {
        let ids = minted_ids(partitions);
        if !ids.is_empty() {
            self.reload_not_excluded.push(ReloadNotExcluded {
                image: ImageIdentity {
                    task_cookie: key.0.cookie,
                    exec_id: key.0.exec,
                },
                file_slot: key.1,
                ids,
            });
        }
    }

    pub(super) fn take_reload_not_excluded(&mut self) -> Vec<ReloadNotExcluded> {
        std::mem::take(&mut self.reload_not_excluded)
    }

    pub(super) fn take_losses(&mut self) -> Vec<ObservationLoss> {
        std::mem::take(&mut self.losses)
    }
}
