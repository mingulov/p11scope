//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/instances.rs

use super::*;

owned_state! {
    /// Births to try again, and the budget for doing it.
    pub(crate) struct BirthRetryState {
        /// (image, file) keys with an admitted call whose next observation
        /// mints the birth quantum. Consumed by that observation; a
        /// failed mint leaves the key unminted so the next admission
        /// re-marks it. Sighting mints (`New`) are unaffected.
        /// Union-capped with `admitted_minted` by the observed-keys cap:
        /// marks beyond it are refused, which fails closed to the old
        /// behavior.
        admitted_pending: BTreeSet<(ImageKey, u32)>,
        /// (image, file) keys whose admitted mint already installed: a
        /// second install for the same key refuses (AlreadySelected) and
        /// a second witness in the same domain would break the
        /// ready-domain binary search. Marks for these keys are refused;
        /// only retirement clears them.
        admitted_minted: BTreeSet<(ImageKey, u32)>,
        /// (image, file) keys sighted `New` that have had no routed call
        /// yet. A later continued observation of such a key carries that
        /// quantum's birth, so the quantum holding the key's first call can
        /// birth it (the cut precedes the image's first record, as for a
        /// same-pass `New`). The admitted mark arrives a pass too late for
        /// that: by then the image's own records are consumed. A retry
        /// fires at most once per quantum and ends with the quantum of the
        /// key's first routed call (see [`BirthRetry`]), a consumed or
        /// absence birth, an admission mark, eviction or retirement; it is
        /// capped by the observed-keys cap, where an unarmed key fails
        /// closed to the old behavior.
        birth_retry: MeteredMap<(ImageKey, u32), BirthRetry>,
        /// Resume point of the at-cap corpse sweep over `birth_retry`
        /// (the last examined key; the next sweep starts after it and
        /// wraps once).
        retry_sweep_cursor: Option<(ImageKey, u32)>,
        /// Retry rows the corpse sweep may still examine this scan pass
        /// (refilled to [`RETRY_SWEEP_PER_PASS`] by
        /// [`Self::begin_scan_pass`]). Spent: an arm at the cap fails
        /// closed (the key stays unarmed, the old full-table behavior).
        retry_sweep_budget: usize,
        /// Arms so far, in order: each arm or re-arm stamps its retry
        /// with the next value (see [`RearmCursor`]).
        retry_arms: u64,
        /// Reseed re-arms in progress: image -> the walk's cursor at its
        /// open (its span and arm stamp). A sliced re-arm acts as if it
        /// ran whole at its open, so the first call routed after the
        /// open becomes the key's usable call even when the walk has not
        /// reached its row yet (see [`Self::note_routed_call`]). The open
        /// span suffices: every row behind the walk was either restarted
        /// by it (armed after the open) or first sighted mid-walk and
        /// restamped then (see [`Self::leave_sighted_retry_to_open_walk`]),
        /// so no row behind it still holds an older stamp. Inserted by
        /// [`Self::open_rearm`], removed when the walk ends or the image
        /// retires; probed only.
        rearm_opened: BTreeMap<ImageKey, RearmCursor>,
        /// Unarmed-at-cap arms not yet disclosed (a subset of
        /// [`RouterCounters::retry_unarmed_at_cap`]).
        retry_unarmed_undisclosed: u64,
        /// Bounded re-offer budget per (image, file) key: how many
        /// times a transiently refused Joint birth already evicted
        /// this key's observation for a fresh mint. Entries are
        /// created only by [`Self::evict_for_birth_reoffer`], dropped
        /// at image/task retirement beside the sibling sets, and the
        /// table refuses past the observed-keys cap, so a long run
        /// cannot grow it without bound.
        birth_reoffers: MeteredMap<(ImageKey, u32), ReofferSpend>,
        /// Expiry index of `birth_reoffers`: (due pass, key) for every
        /// entry, so a pass repays exactly the entries falling due
        /// instead of sweeping the table.
        reoffer_expiry: MeteredMap<(u64, ImageKey, u32), ()>,
        /// Scan passes seen by [`Self::resume_reoffer_budgets`] (the
        /// re-offer repayment clock).
        reoffer_pass: u64,
        /// Keys whose first re-observation after a re-offer eviction
        /// must not carry a birth yet: the evicted instance's
        /// retirement (and its journal domain's refusal) lands in
        /// that same batch's audit, after its claim phase, so a
        /// birth claimed there would meet the still-live sibling
        /// key. The capture consumes the flag at that observation;
        /// the next admitted observation mints as usual.
        birth_reoffer_cooldown: BTreeSet<(ImageKey, u32)>,
    }
}

impl BirthRetryState {
    pub(crate) fn new() -> Self {
        Self {
            admitted_pending: BTreeSet::new(),
            admitted_minted: BTreeSet::new(),
            birth_retry: MeteredMap::new(),
            retry_sweep_cursor: None,
            retry_sweep_budget: RETRY_SWEEP_PER_PASS,
            retry_arms: 0,
            rearm_opened: BTreeMap::new(),
            retry_unarmed_undisclosed: 0,
            birth_reoffers: MeteredMap::new(),
            reoffer_expiry: MeteredMap::new(),
            reoffer_pass: 0,
            birth_reoffer_cooldown: BTreeSet::new(),
        }
    }

    /// The key's sighting is spent or gone: no birth is retried from it.
    pub(super) fn disarm(&mut self, key: &(ImageKey, u32)) {
        self.birth_retry.remove(key);
    }

    /// A call that waited for a scan was lost: a birth still held for the
    /// key's first call goes with the next one instead.
    pub(super) fn first_call_lost(&mut self, key: &(ImageKey, u32)) {
        if let Some(retry) = self.birth_retry.get_mut(key) {
            retry.first_call = None;
        }
    }

    /// The image retired: drop everything kept for its files. Returns how
    /// many plain rows went (the retry and re-offer tables meter their own).
    pub(super) fn image_retired(&mut self, image: ImageKey) -> usize {
        self.rearm_opened.remove(&image);
        let owned = (image, u32::MIN)..=(image, u32::MAX);
        let mut dropped = 0;
        for set in [
            &mut self.admitted_pending,
            &mut self.admitted_minted,
            &mut self.birth_reoffer_cooldown,
        ] {
            let keys: Vec<_> = set.range(owned.clone()).copied().collect();
            dropped += keys.len();
            for key in keys {
                set.remove(&key);
            }
        }
        let retries: Vec<_> = self
            .birth_retry
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        for key in retries {
            self.birth_retry.remove(&key);
        }
        let reoffers: Vec<_> = self
            .birth_reoffers
            .range(owned)
            .map(|(key, _)| *key)
            .collect();
        for key in reoffers {
            self.drop_reoffer(&key);
        }
        dropped
    }

    /// Plain rows a sweep over one task's images walks.
    #[cfg(test)]
    pub(super) fn plain_rows(&self) -> usize {
        self.admitted_pending
            .len()
            .saturating_add(self.admitted_minted.len())
            .saturating_add(self.birth_reoffer_cooldown.len())
    }

    /// The task is gone: drop what is kept for any of its images.
    pub(super) fn task_retired(&mut self, cookie: u64) {
        self.admitted_pending
            .retain(|(owner, _)| owner.cookie != cookie);
        self.admitted_minted
            .retain(|(owner, _)| owner.cookie != cookie);
        self.birth_retry
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.birth_reoffers
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.reoffer_expiry
            .retain(|(_, owner, _), _| owner.cookie != cookie);
        self.birth_reoffer_cooldown
            .retain(|(owner, _)| owner.cookie != cookie);
    }

    /// Drop one key's re-offer entry together with its expiry row.
    pub(super) fn drop_reoffer(&mut self, key: &(ImageKey, u32)) {
        if let Some(spend) = self.birth_reoffers.remove(key) {
            self.reoffer_expiry.remove(&(spend.due, key.0, key.1));
        }
    }
}

/// One sighted key's birth retry: the quantum of its first routed
/// call, once a call routes. The retry exists only until the key's
/// first call: that call's quantum may still offer one birth
/// (whichever of the call and the observation comes first in it),
/// and then the retry ends. A call-less key never offers: an offer
/// without a call guarantees `NoAdmission` (no staged input can
/// match it), spends a re-offer budget evicting, and the spent key
/// wedges the lane on futile retries instead of installing when its
/// first call arrives.
#[derive(Clone, Copy, Default)]
pub(crate) struct BirthRetry {
    first_call: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    /// `first_call` is the first one since the key was sighted, not only the
    /// first after an earlier offer: no other call can carry this birth.
    only_chance: bool,
    /// Arm order (see `InstanceRouter::retry_arms`): a reseed re-arm
    /// leaves retries armed after it opened, which are already fresh.
    armed: u64,
}

/// Retry rows the at-cap corpse sweep may examine per scan pass
/// (see [`InstanceRouter::begin_scan_pass`]): the sweep resumes from
/// a cursor instead of walking the whole retry table per arm.
pub(crate) const RETRY_SWEEP_PER_PASS: usize = 64;

/// One key's outstanding re-offer spends, kept as the scan pass at
/// which they are fully repaid: one spend repays per pass, so the
/// outstanding count at pass `now` is `due - now`. Entries leave the
/// table at their due pass through the expiry index, never by a
/// sweep.
#[derive(Clone, Copy)]
pub(crate) struct ReofferSpend {
    due: u64,
}

/// Resume position of one image's reseed re-arm across Births
/// passes: the next file slot to re-arm, the last observed slot
/// when the re-arm opened (keys sighted above it later arm on their
/// own `New`), and the arm order then: a retry armed after the
/// re-arm opened (a new sighting or a fresh first call between
/// slices) is already fresh, so the walk leaves it to its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RearmCursor {
    next: u32,
    pub(super) last: u32,
    opened: u64,
}

/// One re-arm slice: observed rows re-armed (each one leaf unit),
/// how many of them hold an armed retry afterwards, and the cursor
/// to resume from (`None`: the image is done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RearmSlice {
    pub(crate) rows: usize,
    pub(crate) rearmed: usize,
    pub(crate) rest: Option<RearmCursor>,
}

impl InstanceRouter {
    /// Record an admitted call's (image, file): the next observation
    /// for a continued key reports `AdmittedFirst` once, minting the
    /// birth quantum the sighting slice wasted. Only the
    /// coordinator's admission path calls this (a bare join is not
    /// an admission). Idempotent; refused for already-minted keys
    /// and past the union cap (both fail closed to the old
    /// behavior: no quantum, no poison).
    pub(crate) fn mark_admitted(&mut self, image: ImageIdentity, file: u32) {
        self.counts.mark_attempted();
        let key = (ImageKey::from(image), file);
        // The retry stays armed across admission: the offer consumes
        // it (see `note_birth_offer`), so a call-less admission
        // still births when its first call routes instead of losing
        // the retry to a birth the observation never carried.
        if self.retries.admitted_minted.contains(&key)
            || self.retries.admitted_pending.contains(&key)
        {
            self.counts.mark_refused_duplicate();
            return;
        }
        let marked = self.retries.admitted_pending.len() + self.retries.admitted_minted.len();
        if marked >= self.limits.observed_keys {
            self.counts.mark_refused_at_cap();
            return;
        }
        self.retries.admitted_pending.insert(key);
    }

    /// Count coordinator admissions that found no binding for their
    /// image (diagnostic-only funnel beside the mark counts).
    pub(crate) fn note_admission_binding_misses(&mut self, misses: u64) {
        self.counts.admissions_without_binding(misses);
    }

    /// Whether this key's continued observation still carries a birth:
    /// it was sighted `New` and its retry has not ended (see
    /// [`BirthRetry`]). Test-only: production decisions use
    /// [`Self::note_birth_offer`] and [`Self::end_birth_retry`].
    #[cfg(test)]
    pub(crate) fn birth_retry_armed(&self, image: ImageIdentity, file: u32) -> bool {
        let key = (ImageKey::from(image), file);
        self.retries.birth_retry.contains_key(&key) && self.observations.holds(&key)
    }

    /// Whether this key's `New` or `AdmittedFirst` sighting may
    /// offer its birth: the key is observed, its retry is armed, and
    /// a call already routed (the birth arrives with its first call,
    /// never idle). A call-less sighting offers nothing but stays
    /// armed: the retry waits for the first call instead of spending
    /// a re-offer budget on a guaranteed `NoAdmission`.
    #[cfg(test)]
    pub(crate) fn birth_sighting_may_offer(&self, image: ImageIdentity, file: u32) -> bool {
        let key = (ImageKey::from(image), file);
        self.observations.holds(&key)
            && self
                .retries
                .birth_retry
                .get(&key)
                .is_some_and(|retry| retry.first_call.is_some())
    }

    /// Note that this key's observation offers a birth in `quantum`
    /// (a `New`, an `AdmittedFirst` or a retry). Returns whether a
    /// sighting retry may offer it: armed, and a call already routed.
    /// Unarmed keys, and armed keys with no call yet, note nothing.
    pub(crate) fn note_birth_offer(
        &mut self,
        image: ImageIdentity,
        file: u32,
        quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    ) -> bool {
        let key = (ImageKey::from(image), file);
        if !self.observations.holds(&key) {
            return false;
        }
        if !self.retries.birth_retry.contains_key(&key) {
            return false;
        }
        match self
            .retries
            .birth_retry
            .get(&key)
            .and_then(|retry| retry.first_call)
        {
            // The first call's quantum offers its one birth; any later
            // quantum is past the first record: the retry ends.
            Some(call) => {
                self.retries.birth_retry.remove(&key);
                call == quantum
            }
            // No call yet: offer nothing, stay armed. The first
            // routed call's quantum offers (see above); an idle
            // offer could never match an input.
            None => false,
        }
    }

    /// Whether only a scan in this very `quantum` can still offer the birth of
    /// this key: its first call came in it.
    pub(crate) fn birth_needs_scan_now(
        &self,
        image: ImageIdentity,
        file: u32,
        quantum: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    ) -> bool {
        let retry = self.retries.birth_retry.get(&(ImageKey::from(image), file));
        quantum.is_some()
            && retry.is_some_and(|retry| retry.only_chance && retry.first_call == quantum)
    }

    /// Note a call routed to this key in `quantum` (`None`: no
    /// collected quantum, so no birth can follow). The first call's
    /// quantum is kept for its one offer; later quanta keep it. A
    /// call with no retry yet pre-arms one (ticks route before they
    /// scan, so the first call lands before the first arming scan,
    /// and a later call re-arms after a consumed attempt): the
    /// pre-armed retry waits for the sighting that observes the key
    /// (or the next observation when already observed), offering once
    /// in the waiting call's quantum. A key that never scans again
    /// leaves a corpse that persists until its next scan: arm evicts
    /// only unobserved entries (still bounded: corpses ⊆ observed ≤
    /// cap). A rebirth for a sealed key refuses as a healthy
    /// duplicate instead of sealing twice.
    pub(crate) fn note_routed_call(
        &mut self,
        image: ImageIdentity,
        file: u32,
        quantum: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    ) {
        let key = (ImageKey::from(image), file);
        let Some(quantum) = quantum else {
            self.retries.birth_retry.remove(&key);
            return;
        };
        let waited = self.retries.birth_retry.contains_key(&key);
        if !waited {
            self.arm_birth_retry(key);
        }
        // A waiting retry's first call arms it afresh in arm order:
        // a reseed re-arm opened before this call leaves it (the
        // call came after the re-arm, as if the re-arm ran whole).
        // For the same reason a call held from before an open
        // re-arm, on a row observed in its span with a stamp older
        // than the open (a row the walk still restarts), is already
        // logically restarted: the first call after the open
        // replaces it, even before the walk gets there.
        let walk = self.retries.rearm_opened.get(&key.0).copied();
        let pending_restart = walk.is_some_and(|walk| {
            (walk.next..=walk.last).contains(&key.1) && self.observations.holds(&key)
        });
        if self.retries.birth_retry.get(&key).is_some_and(|retry| {
            retry.first_call.is_none()
                || (pending_restart && walk.is_some_and(|walk| retry.armed <= walk.opened))
        }) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.retries.birth_retry.get_mut(&key) {
                retry.first_call = Some(quantum);
                retry.only_chance = waited;
                retry.armed = armed;
            }
        }
    }

    /// End a key's sighting retry: its birth candidate was consumed
    /// (attempted, whatever the outcome). The key mints, cancelling
    /// any same-quantum admission mark, so later admissions stay plain
    /// continuations and no second birth is offered for the now-Joint
    /// key (at most one birth attempt per key). Capped like any mint:
    /// a pending mark swaps for the mint, otherwise the mint needs a
    /// free union slot.
    pub(crate) fn end_birth_retry(&mut self, image: ImageIdentity, file: u32) {
        let key = (ImageKey::from(image), file);
        self.retries.birth_retry.remove(&key);
        let had_pending = self.retries.admitted_pending.remove(&key);
        if had_pending
            || self.retries.admitted_pending.len() + self.retries.admitted_minted.len()
                < self.limits.observed_keys
        {
            self.retries.admitted_minted.insert(key);
        }
    }

    /// The current partition count of one observed key (length
    /// metadata of its newest observation, a probe): what a birth
    /// re-offer for it walks. Zero for an unobserved key.
    pub(crate) fn reoffer_partitions(&self, image: ImageIdentity, file: u32) -> usize {
        self.observations
            .newest(&(ImageKey::from(image), file))
            .map_or(0, |observation| observation.partitions.len())
    }

    /// Open one voided image's reseed re-arm: the cursor spans its
    /// observed files up to the last one observed now. `None` for an
    /// unknown or retired image (nothing to re-arm). A probe (one
    /// edge lookup), never a walk of the image's rows.
    pub(crate) fn open_rearm(&mut self, image: ImageIdentity) -> Option<RearmCursor> {
        let key = ImageKey::from(image);
        if self.image_retired(key) {
            return None;
        }
        let last = self
            .observations
            .files_between(key, u32::MIN, u32::MAX)
            .next_back()?;
        let cursor = RearmCursor {
            next: u32::MIN,
            last,
            opened: self.retries.retry_arms,
        };
        self.retries.rearm_opened.insert(key, cursor);
        Some(cursor)
    }

    /// Re-arm the birth retry for at most `limit` observed files of
    /// one voided image from `cursor`, so each re-armed key's next
    /// continued observation offers one more birth for a reseed. The
    /// walk ranges over this owner's rows only (the (image, file)
    /// key orders owners together) and peeks one row past the slice
    /// to name the resume point. A retired image re-arms nothing.
    pub(crate) fn rearm_image_slice(
        &mut self,
        image: ImageIdentity,
        cursor: RearmCursor,
        limit: usize,
    ) -> RearmSlice {
        debug_assert!(limit > 0, "a re-arm slice processes at least one row");
        let key = ImageKey::from(image);
        if self.image_retired(key) {
            self.retries.rearm_opened.remove(&key);
            return RearmSlice {
                rows: 0,
                rearmed: 0,
                rest: None,
            };
        }
        let files: Vec<u32> = self
            .observations
            .files_between(key, cursor.next, cursor.last)
            .take(limit.saturating_add(1))
            .collect();
        #[cfg(test)]
        self.meter_router_visits(files.len());
        let rest = files.get(limit).map(|next| RearmCursor {
            next: *next,
            ..cursor
        });
        let mut slice = RearmSlice {
            rows: 0,
            rearmed: 0,
            rest,
        };
        for file in files.into_iter().take(limit) {
            slice.rows += 1;
            let fresh = self
                .retries
                .birth_retry
                .get(&(key, file))
                .is_some_and(|retry| retry.armed > cursor.opened);
            if !fresh {
                self.rearm_birth_retry((key, file));
            }
            if self.retries.birth_retry.contains_key(&(key, file)) {
                slice.rearmed += 1;
            }
        }
        if slice.rest.is_none() {
            self.retries.rearm_opened.remove(&key);
        }
        slice
    }

    /// Open reseed re-arms the router tracks (tests only).
    #[cfg(test)]
    pub(crate) fn rearm_open_len_for_test(&self) -> usize {
        self.retries.rearm_opened.len()
    }

    /// Re-arm every observed file of one voided image in one call
    /// (tests only; the Joint machine re-arms in bounded slices).
    /// Returns how many keys re-armed.
    #[cfg(test)]
    pub(crate) fn rearm_image_for_reseed(&mut self, image: ImageIdentity) -> usize {
        let mut cursor = self.open_rearm(image);
        let mut rearmed = 0;
        while let Some(at) = cursor {
            let slice = self.rearm_image_slice(image, at, usize::MAX);
            rearmed += slice.rearmed;
            cursor = slice.rest;
        }
        rearmed
    }

    /// Arm the birth retry for a key just sighted `New`. A mint is
    /// always a new incarnation, so an existing entry restarts fresh:
    /// a dead incarnation's first call never spends the new one's
    /// offer. At the cap, entries whose observations were evicted go
    /// first; a still-full set leaves the key unarmed (the old
    /// behavior).
    pub(super) fn arm_birth_retry(&mut self, key: (ImageKey, u32)) {
        // A present retry keeps its recorded first call (a pre-armed
        // retry already waits with it); only a reseed restarts fresh
        // (see `rearm_birth_retry`).
        if self.retries.birth_retry.contains_key(&key) {
            return;
        }
        if self.retries.birth_retry.len() >= self.limits.observed_keys {
            self.sweep_retry_corpse();
        }
        if self.retries.birth_retry.len() < self.limits.observed_keys {
            let armed = self.next_retry_arm();
            self.retries.birth_retry.insert(
                key,
                BirthRetry {
                    first_call: None,
                    only_chance: false,
                    armed,
                },
            );
        } else {
            // Fail closed, counted: the Births tail discloses it.
            self.counts.retry_unarmed_at_cap();
            self.retries.retry_unarmed_undisclosed =
                self.retries.retry_unarmed_undisclosed.saturating_add(1);
        }
    }

    /// A key first sighted while a reseed re-arm of its image is
    /// open, inside the open span, was not observed when the re-arm
    /// opened: a re-arm run whole at its open would never have
    /// restarted it. Its pre-armed retry (a call routed before the
    /// sighting) therefore keeps that call: restamp it in arm order
    /// so the walk leaves it. A probe, never a walk.
    pub(super) fn leave_sighted_retry_to_open_walk(&mut self, key: (ImageKey, u32)) {
        let Some(walk) = self.retries.rearm_opened.get(&key.0).copied() else {
            return;
        };
        if !(walk.next..=walk.last).contains(&key.1)
            || !self
                .retries
                .birth_retry
                .get(&key)
                .is_some_and(|retry| retry.armed <= walk.opened)
        {
            return;
        }
        let armed = self.next_retry_arm();
        if let Some(retry) = self.retries.birth_retry.get_mut(&key) {
            retry.armed = armed;
        }
    }

    /// Take the unarmed-at-cap arms not yet disclosed (see
    /// [`RouterCounters::retry_unarmed_at_cap`]). The Births tail
    /// takes once per pass; the terminal drains (every stop path's
    /// count read and the final dispatcher) take the remainder. Take
    /// semantics make every drain additive: each arm is disclosed
    /// exactly once.
    pub(crate) fn take_retry_unarmed_at_cap(&mut self) -> u64 {
        std::mem::take(&mut self.retries.retry_unarmed_undisclosed)
    }

    /// Free one retry slot at the cap: examine retry rows from the
    /// sweep cursor (wrapping once past the end), dropping the first
    /// corpse found (a retry whose key has no observation), until one
    /// slot frees or this pass's sweep budget is spent. Each examined
    /// row costs one budget unit, so a scan pass examines at most
    /// [`RETRY_SWEEP_PER_PASS`] retry rows however many keys arm at
    /// the cap; the cursor resumes the walk next pass.
    fn sweep_retry_corpse(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        while self.retries.retry_sweep_budget > 0 {
            let after = match self.retries.retry_sweep_cursor {
                Some(cursor) => self
                    .retries
                    .birth_retry
                    .range((Excluded(cursor), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
                None => None,
            };
            let Some(next) = after.or_else(|| {
                self.retries
                    .birth_retry
                    .range(..)
                    .next()
                    .map(|(key, _)| *key)
            }) else {
                return;
            };
            self.retries.retry_sweep_budget -= 1;
            self.retries.retry_sweep_cursor = Some(next);
            if !self.observations.holds(&next) {
                self.retries.birth_retry.remove(&next);
                return;
            }
        }
    }

    /// Restart the birth retry for a reseed: unlike [`Self::arm_birth_retry`],
    /// a present retry restarts fresh, so a dead incarnation's first
    /// call never spends the new one's offer.
    fn rearm_birth_retry(&mut self, key: (ImageKey, u32)) {
        if self.retries.birth_retry.contains_key(&key) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.retries.birth_retry.get_mut(&key) {
                *retry = BirthRetry {
                    first_call: None,
                    only_chance: false,
                    armed,
                };
            }
            return;
        }
        self.arm_birth_retry(key);
    }

    /// Armed retries (tests only).
    #[cfg(test)]
    pub(crate) fn birth_retry_len_for_test(&self) -> usize {
        self.retries.birth_retry.len()
    }

    /// The next arm in arm order.
    fn next_retry_arm(&mut self) -> u64 {
        self.retries.retry_arms = self.retries.retry_arms.saturating_add(1);
        self.retries.retry_arms
    }

    /// Record a successful admitted mint: later admissions for the
    /// key stay plain continuations, so at most one birth per key
    /// ever reaches the seal. Infallible by construction: the key
    /// left the pending set at its observation, so the union never
    /// exceeds the cap by more than the in-flight note.
    pub(crate) fn note_minted(&mut self, image: ImageIdentity, file: u32) {
        self.retries
            .admitted_minted
            .insert((ImageKey::from(image), file));
    }

    /// Resume every key's re-offer budget by one spend, once per
    /// scan pass. Budgets resume per pass (owner rule): a stuck key's
    /// re-offers pause while spent, then retry at one evict per pass
    /// instead of wedging the lane on futile retries forever. The
    /// per-key outstanding cap never rises (spends still stop at
    /// three); only time repays them.
    pub(crate) fn resume_reoffer_budgets(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        self.retries.reoffer_pass = self.retries.reoffer_pass.saturating_add(1);
        let floor = ImageKey { cookie: 0, exec: 0 };
        // Only entries falling due this pass: one index row each,
        // so a pass costs the repayments it makes, never the table.
        let due: Vec<(u64, ImageKey, u32)> = self
            .retries
            .reoffer_expiry
            .range((
                Unbounded,
                Excluded((self.retries.reoffer_pass.saturating_add(1), floor, u32::MIN)),
            ))
            .map(|(row, _)| *row)
            .collect();
        for row in due {
            self.retries.reoffer_expiry.remove(&row);
            self.retries.birth_reoffers.remove(&(row.1, row.2));
        }
    }

    /// Start one scan pass of router bookkeeping: refill the at-cap
    /// retry sweep budget and repay one re-offer spend per key. The
    /// capture calls this once per scan pass.
    pub(crate) fn begin_scan_pass(&mut self) {
        self.retries.retry_sweep_budget = RETRY_SWEEP_PER_PASS;
        self.resume_reoffer_budgets();
    }

    /// Outstanding re-offer spends of one tabled key at this pass.
    pub(super) fn reoffer_spent(&self, key: &(ImageKey, u32)) -> u8 {
        self.retries.birth_reoffers.get(key).map_or(0, |spend| {
            u8::try_from(spend.due.saturating_sub(self.retries.reoffer_pass)).unwrap_or(u8::MAX)
        })
    }

    /// Re-offer a transiently refused Joint birth: evict the
    /// key's current observation (the same disclosed loss as a
    /// capacity eviction) and clear its minted mark, so the next
    /// scan mints a fresh instance whose registration can carry
    /// a new birth. Only the birth coordinator calls this, and
    /// only for refusals that installed no grant and reached no
    /// seal, so at most one birth per key still reaches the seal:
    /// the evicted instance's feed was selected S1Only (or never
    /// registered) and the fresh instance is a distinct key.
    /// Bounded per key (see [`Self::resume_reoffer_budgets`]); a
    /// refused re-offer (unknown, retired, faulted, or budget
    /// spent) changes nothing.
    pub(crate) fn evict_for_birth_reoffer(&mut self, image: ImageIdentity, file: u32) -> bool {
        /// Re-offers per (image, file) key before the refusal is
        /// final. Small: each re-offer splits the instance row.
        const MAX_BIRTH_REOFFERS_PER_KEY: u8 = 3;
        let key = (ImageKey::from(image), file);
        if RetirementLedger::index(key.0.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.image_retired(key.0)
            || self.standing.is_discredited(&key)
            || !self.observations.holds(&key)
        {
            return false;
        }
        let spent = self.reoffer_spent(&key);
        if spent >= MAX_BIRTH_REOFFERS_PER_KEY
            || (spent == 0 && self.retries.birth_reoffers.len() >= self.limits.observed_keys)
        {
            return false;
        }
        // One more spend repays one pass later: move the key's due
        // pass (and its expiry row) out by one.
        let due = self
            .retries
            .reoffer_pass
            .saturating_add(u64::from(spent))
            .saturating_add(1);
        self.retries.drop_reoffer(&key);
        self.retries
            .birth_reoffers
            .insert(key, ReofferSpend { due });
        self.retries.reoffer_expiry.insert((due, key.0, key.1), ());
        let _partitions = self.observations.evict(&key);
        #[cfg(test)]
        self.meter_router_visits(_partitions);
        self.retries.birth_retry.remove(&key);
        self.observations.take_carried(&key);
        self.retries.admitted_minted.remove(&key);
        self.retries.admitted_pending.remove(&key);
        self.retries.birth_reoffer_cooldown.insert(key);
        self.counts.observed_evicted(1);
        true
    }

    /// Consume the one-observation birth cooldown a re-offer
    /// eviction armed for this key. The capture calls this at
    /// the key's first re-observation and withholds that
    /// observation's birth cut when it returns true.
    pub(crate) fn take_birth_reoffer_cooldown(&mut self, image: ImageIdentity, file: u32) -> bool {
        self.retries
            .birth_reoffer_cooldown
            .remove(&(ImageKey::from(image), file))
    }

    /// A continued observation for a marked key reports
    /// `AdmittedFirst` and consumes the mark; the mint site records
    /// the success with `note_minted`, while a failed mint leaves
    /// the key unminted so the next admission re-marks it.
    pub(super) fn continued_outcome(&mut self, key: (ImageKey, u32)) -> ObserveOutcome {
        if self.retries.admitted_pending.remove(&key) {
            self.counts.admitted_first();
            ObserveOutcome::AdmittedFirst
        } else {
            ObserveOutcome::Continued
        }
    }

    /// Admitted-mint telemetry for the stop disclosure: observations
    /// that reported `AdmittedFirst`, and keys whose birth attached.
    /// Counts only.
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        (
            self.counts.totals().admitted_first,
            self.retries.admitted_minted.len(),
        )
    }

    /// Diagnostic-only mark funnel beside [`Self::admitted_mint_counts`]:
    /// mark attempts, duplicate refusals, cap refusals, and binding
    /// misses. Counts only.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        let counts = self.counts.totals();
        (
            counts.marks_attempted,
            counts.marks_refused_dup,
            counts.marks_refused_cap,
            counts.admission_binding_miss,
        )
    }
}
