//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;

owned_state! {
    /// Domain keys and bindings: which images were seen, which keys they
    /// hold, and each key's death evidence.
    pub(super) struct Domains {
        /// Test-only Births-path journal visit meter: rows examined
        /// by journal-map iterations (keys, image buckets, taints,
        /// retained rows) the Births pass reaches (reseed bootstrap
        /// clears, reoffer mint probes, void-scoped clears). Short
        /// circuits bump the length (an upper bound). Never authority;
        /// production builds compile it out.
        #[cfg(test)]
        test_births_visits: std::cell::Cell<usize>,
        keys: Tracked<BTreeMap<JournalDomainKey, JournalDomainState>>,
        /// Death evidence for dead keys (one entry per dead key, bounded
        /// by the key table): when each death was recorded and whether
        /// any refusal grounds in a capable frame. Lives outside the
        /// size-pinned per-key state; incarnation minting reads it.
        death_marks: BTreeMap<JournalDomainKey, JournalDeathMarks>,
        /// Births passes served so far: the clock every fallback backoff
        /// counts against ([`JournalAdapter::tick_fallback_backoff`]).
        fallback_pass: u64,
        image_keys: Tracked<BTreeMap<(u64, u64), Vec<JournalDomainKey>>>,
        /// The latest minted incarnation of each admission binding, keyed
        /// by the binding's incarnation-0 base (B2, round 13): resolving a
        /// binding reads one entry instead of walking the image's whole
        /// append-only key list (INV-2). Only the latest incarnation can
        /// be live: a successor mints past a permanently dead latest
        /// (refused, tainted or ended, flags that never clear), and the
        /// quarantine-end mint retires its blocked latest first. Updated
        /// beside both production `image_keys` appends (attestation,
        /// quorum mint).
        binding_latest: BTreeMap<JournalDomainKey, JournalDomainKey>,
        /// (Image, router, caller) triple to domain-tag resolution
        /// (fix3 B2): the mint resolves its binding with one probe
        /// instead of walking the image's whole append-only key list
        /// (INV-2). Updated beside both production `image_keys`
        /// appends, like `binding_latest`; ambiguity sticks because
        /// the history it summarizes never shrinks.
        binding_domain_tags: BTreeMap<((u64, u64), u64, u32), DomainTagResolution>,
        /// The last uses-quorum successor minted per binding (fix2 F2),
        /// keyed by the binding's incarnation-0 base: the minted
        /// incarnation plus the void era (`voided_through`) it minted
        /// in. Bounds the mint to one successor per binding per era —
        /// a live latest that still matches this record refuses as
        /// AlreadyMinted instead of churning. One entry per binding
        /// that ever quorum-minted, bounded by the key table.
        quorum_mints: BTreeMap<JournalDomainKey, (u32, u64)>,
        /// Test-only count of binding-incarnation resolutions, for the
        /// per-bind work bound.
        #[cfg(test)]
        binding_resolutions: std::cell::Cell<usize>,
        sightings: Tracked<BTreeMap<(u64, u64), ImageSighting>>,
    }
}

impl Domains {
    pub(super) fn key_states(&self) -> &Tracked<BTreeMap<JournalDomainKey, JournalDomainState>> {
        &self.keys
    }

    pub(super) fn image_keys(&self) -> &Tracked<BTreeMap<(u64, u64), Vec<JournalDomainKey>>> {
        &self.image_keys
    }

    pub(super) fn sightings(&self) -> &Tracked<BTreeMap<(u64, u64), ImageSighting>> {
        &self.sightings
    }

    pub(super) fn death_marks(&self) -> &BTreeMap<JournalDomainKey, JournalDeathMarks> {
        &self.death_marks
    }

    pub(super) fn binding_latest(&self) -> &BTreeMap<JournalDomainKey, JournalDomainKey> {
        &self.binding_latest
    }

    pub(super) fn binding_domain_tags(
        &self,
    ) -> &BTreeMap<((u64, u64), u64, u32), DomainTagResolution> {
        &self.binding_domain_tags
    }

    pub(super) fn quorum_mints(&self) -> &BTreeMap<JournalDomainKey, (u32, u64)> {
        &self.quorum_mints
    }

    /// The Births-pass clock that backoffs and quarantines count.
    pub(super) fn fallback_pass(&self) -> u64 {
        self.fallback_pass
    }

    pub(super) fn tick_pass(&mut self) {
        self.fallback_pass = self.fallback_pass.saturating_add(1);
    }

    /// Bind a new key to its image and binding; false when it exists.
    pub(super) fn insert_key(&mut self, key: JournalDomainKey) -> bool {
        // Asked for every admitted call. An edit also when the key is known:
        // each such call restarts the scans that watch the keys.
        if self.keys.edit().contains_key(&key) {
            return false;
        }
        let begins_behind = self.other_libraries_settled_through(key);
        self.keys.edit().insert(
            key,
            JournalDomainState {
                begins_behind,
                ..JournalDomainState::default()
            },
        );
        self.image_keys
            .edit()
            .entry((key.cookie, key.exec))
            .or_default()
            .push(key);
        let latest = self
            .binding_latest
            .entry(JournalDomainKey {
                incarnation: 0,
                ..key
            })
            .or_insert(key);
        if key.incarnation >= latest.incarnation {
            *latest = key;
        }
        self.note_binding_domain_tag(key);
        true
    }

    /// How far the calls of this program are settled under the keys of its
    /// other libraries: sealed or ended. What the library of `key` did up to
    /// there was not kept.
    fn other_libraries_settled_through(&self, key: JournalDomainKey) -> u64 {
        let keys = self.image_keys.get(&(key.cookie, key.exec));
        keys.into_iter()
            .flatten()
            .filter(|other| !other.same_binding(&key))
            .filter_map(|other| self.keys.get(other))
            .map(|state| state.sealed_through.max(state.void_fence))
            .max()
            .unwrap_or(0)
    }

    pub(super) fn note_quorum_mint(&mut self, base: JournalDomainKey, incarnation: u32, era: u64) {
        self.quorum_mints.insert(base, (incarnation, era));
    }

    /// Refuse a key for good; returns its era and whether the model holds
    /// it. `capable` says whether a capable frame grounds the refusal.
    pub(super) fn refuse(&mut self, key: JournalDomainKey, capable: bool) -> (u64, bool) {
        let state = self.keys.edit().get_mut(&key).expect("refused key");
        state.refused = true;
        let held = (state.era, state.model_registered);
        self.note_refused_mark(key, capable);
        held
    }

    /// Taint a key; false for an unknown one.
    pub(super) fn taint_key(&mut self, key: JournalDomainKey) -> bool {
        let Some(state) = self.keys.edit().get_mut(&key) else {
            return false;
        };
        state.tainted = true;
        self.note_tainted_mark(key);
        true
    }

    /// End a key's era.
    pub(super) fn end_era(&mut self, key: JournalDomainKey) {
        if let Some(state) = self.keys.edit().get_mut(&key) {
            state.era_ended = true;
        }
        self.note_ended_mark(key);
    }

    /// Raise a key's void fence; returns its era and whether the model
    /// holds it, or None for an unknown key.
    pub(super) fn fence_key(&mut self, key: JournalDomainKey, upper: u64) -> Option<(u64, bool)> {
        let state = self.keys.edit().get_mut(&key)?;
        state.void_fence = state.void_fence.max(upper);
        Some((state.era, state.model_registered))
    }

    /// Forget a key's bootstrap pins.
    pub(super) fn drop_pins(&mut self, key: JournalDomainKey) -> Option<&JournalDomainState> {
        let state = self.keys.edit().get_mut(&key)?;
        state.bootstraps.clear();
        Some(state)
    }

    pub(super) fn drop_all_pins(&mut self) {
        for state in self.keys.edit().values_mut() {
            state.bootstraps.clear();
        }
    }

    pub(super) fn pin_bootstrap(&mut self, key: JournalDomainKey, era: u64, birth_cut: u64) {
        let state = self.keys.edit().get_mut(&key).expect("sealed key");
        state.bootstraps.insert(era, birth_cut);
    }

    pub(super) fn register_model(&mut self, key: JournalDomainKey) {
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .model_registered = true;
    }

    /// Keep the highest bounded-loss upper recorded for a key.
    pub(super) fn bound_upper(&mut self, key: JournalDomainKey, upper: u64) {
        let state = self.keys.edit().get_mut(&key).expect("sealed key");
        state.bounded_upper = Some(state.bounded_upper.map_or(upper, |kept| kept.max(upper)));
    }

    pub(super) fn seal_through(&mut self, key: JournalDomainKey, frontier: u64) {
        let state = self.keys.edit().get_mut(&key).expect("sealed key");
        state.sealed_through = frontier;
    }

    pub(super) fn note_completed(&mut self, key: JournalDomainKey, completed: bool) {
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .era_completed = completed;
    }

    /// An S1-only original of this key was disposed.
    pub(super) fn refuse_original(&mut self, key: JournalDomainKey) {
        if let Some(state) = self.keys.edit().get_mut(&key) {
            state.s1only_original_refused = true;
        }
    }

    /// Record a key's fallback fence and take its straddler tally: the
    /// close names straddlers once.
    pub(super) fn set_fallback(
        &mut self,
        key: JournalDomainKey,
        fence: FallbackFenceMark,
    ) -> (u32, bool) {
        let marks = self.death_marks.entry(key).or_default();
        marks.fallback = Some(fence);
        let straddler = marks.straddler.take();
        let unscanned = std::mem::take(&mut marks.straddlers_unscanned);
        (u32::from(straddler.is_some()), unscanned)
    }

    /// Keep a straddler of the predecessor's fence for the key's own close.
    pub(super) fn note_straddler(&mut self, key: JournalDomainKey, begin: u64) {
        self.death_marks
            .entry(key)
            .or_default()
            .straddler
            .get_or_insert(begin);
    }

    pub(super) fn note_straddlers_unscanned(&mut self, key: JournalDomainKey) {
        self.death_marks
            .entry(key)
            .or_default()
            .straddlers_unscanned = true;
    }

    /// A reseed starts a new episode for this key: its pins and straddler
    /// tally belong to the refused earlier birth.
    pub(super) fn reseed(&mut self, key: JournalDomainKey) {
        self.drop_pins(key);
        if let Some(marks) = self.death_marks.get_mut(&key) {
            marks.straddler = None;
            marks.straddlers_unscanned = false;
        }
    }

    /// Record one image observation; false when a new image cannot be
    /// tracked (`saturated` taint, or the sighting bound `limit`).
    pub(super) fn note_sighting(
        &mut self,
        image: (u64, u64),
        affecting: bool,
        history: bool,
        ordinal: u64,
        saturated: bool,
        limit: usize,
    ) -> bool {
        if let Some(sighting) = self.sightings.edit().get_mut(&image) {
            sighting.first_seen = sighting.first_seen.min(ordinal);
            if affecting {
                sighting.first_affecting = Some(
                    sighting
                        .first_affecting
                        .map_or(ordinal, |at| at.min(ordinal)),
                );
            }
            if history {
                sighting.first_history =
                    Some(sighting.first_history.map_or(ordinal, |at| at.min(ordinal)));
            }
            return true;
        }
        if saturated {
            return false;
        }
        if self.sightings.len() >= limit {
            return false;
        }
        self.sightings.edit().insert(
            image,
            ImageSighting {
                first_seen: ordinal,
                first_affecting: affecting.then_some(ordinal),
                first_history: history.then_some(ordinal),
            },
        );
        true
    }

    /// Forget one image's sighting; true when it was recorded.
    pub(super) fn forget_sighting(&mut self, image: (u64, u64)) -> bool {
        self.sightings.edit().remove(&image).is_some()
    }

    /// Record one bound key's domain tag under its (image,
    /// router, caller) triple. Called beside both production
    /// `image_keys` appends; tests posing keys directly maintain it
    /// the same way. Ambiguity sticks: once two tags share a
    /// triple, the append-only history keeps them shared.
    pub(super) fn note_binding_domain_tag(&mut self, key: JournalDomainKey) {
        let triple = ((key.cookie, key.exec), key.router, key.caller);
        self.binding_domain_tags
            .entry(triple)
            .and_modify(|slot| {
                if *slot != DomainTagResolution::Unique(key.domain_tag) {
                    *slot = DomainTagResolution::Ambiguous;
                }
            })
            .or_insert(DomainTagResolution::Unique(key.domain_tag));
    }

    /// Record one key's refusal grounding (capable frame or dead
    /// frame) for incarnation fencing.
    pub(super) fn note_refused_mark(&mut self, key: JournalDomainKey, capable: bool) {
        let marks = self.death_marks.entry(key).or_default();
        marks.refused_capable = Some(marks.refused_capable.map_or(capable, |was| was || capable));
    }

    /// Record one key's taint for incarnation fencing.
    fn note_tainted_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().tainted = true;
    }

    /// Record one key's clean close for incarnation fencing.
    pub(super) fn note_ended_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().ended = true;
    }

    pub(super) fn new() -> Self {
        Self {
            #[cfg(test)]
            test_births_visits: std::cell::Cell::new(0),
            keys: Tracked::new(BTreeMap::new()),
            death_marks: BTreeMap::new(),
            fallback_pass: 0,
            image_keys: Tracked::new(BTreeMap::new()),
            binding_latest: BTreeMap::new(),
            binding_domain_tags: BTreeMap::new(),
            quorum_mints: BTreeMap::new(),
            #[cfg(test)]
            binding_resolutions: std::cell::Cell::new(0),
            sightings: Tracked::new(BTreeMap::new()),
        }
    }
}
