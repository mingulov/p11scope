//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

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
pub(super) struct BirthRetry {
    first_call: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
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
pub(super) struct ReofferSpend {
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
        self.counters.marks_attempted = self.counters.marks_attempted.saturating_add(1);
        let key = (ImageKey::from(image), file);
        // The retry stays armed across admission: the offer consumes
        // it (see `note_birth_offer`), so a call-less admission
        // still births when its first call routes instead of losing
        // the retry to a birth the observation never carried.
        if self.admitted_minted.contains(&key) || self.admitted_pending.contains(&key) {
            self.counters.marks_refused_dup = self.counters.marks_refused_dup.saturating_add(1);
            return;
        }
        let marked = self.admitted_pending.len() + self.admitted_minted.len();
        if marked >= self.limits.observed_keys {
            self.counters.marks_refused_cap = self.counters.marks_refused_cap.saturating_add(1);
            return;
        }
        self.admitted_pending.insert(key);
    }

    /// Count coordinator admissions that found no binding for their
    /// image (diagnostic-only funnel beside the mark counts).
    pub(crate) fn note_admission_binding_misses(&mut self, misses: u64) {
        self.counters.admission_binding_miss =
            self.counters.admission_binding_miss.saturating_add(misses);
    }

    /// Whether this key's continued observation still carries a birth:
    /// it was sighted `New` and its retry has not ended (see
    /// [`BirthRetry`]). Test-only: production decisions use
    /// [`Self::note_birth_offer`] and [`Self::end_birth_retry`].
    #[cfg(test)]
    pub(crate) fn birth_retry_armed(&self, image: ImageIdentity, file: u32) -> bool {
        let key = (ImageKey::from(image), file);
        self.birth_retry.contains_key(&key) && self.observed.contains_key(&key)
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
        self.observed.contains_key(&key)
            && self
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
        if !self.observed.contains_key(&key) {
            return false;
        }
        if !self.birth_retry.contains_key(&key) {
            return false;
        }
        match self
            .birth_retry
            .get(&key)
            .and_then(|retry| retry.first_call)
        {
            // The first call's quantum offers its one birth; any later
            // quantum is past the first record: the retry ends.
            Some(call) => {
                self.birth_retry.remove(&key);
                call == quantum
            }
            // No call yet: offer nothing, stay armed. The first
            // routed call's quantum offers (see above); an idle
            // offer could never match an input.
            None => false,
        }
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
            self.birth_retry.remove(&key);
            return;
        };
        if !self.birth_retry.contains_key(&key) {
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
        let walk = self.rearm_opened.get(&key.0).copied();
        let pending_restart = walk.is_some_and(|walk| {
            (walk.next..=walk.last).contains(&key.1) && self.observed.contains_key(&key)
        });
        if self.birth_retry.get(&key).is_some_and(|retry| {
            retry.first_call.is_none()
                || (pending_restart && walk.is_some_and(|walk| retry.armed <= walk.opened))
        }) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.birth_retry.get_mut(&key) {
                retry.first_call = Some(quantum);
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
        self.birth_retry.remove(&key);
        let had_pending = self.admitted_pending.remove(&key);
        if had_pending
            || self.admitted_pending.len() + self.admitted_minted.len() < self.limits.observed_keys
        {
            self.admitted_minted.insert(key);
        }
    }

    /// The current partition count of one observed key (length
    /// metadata of its newest observation, a probe): what a birth
    /// re-offer for it walks. Zero for an unobserved key.
    pub(crate) fn reoffer_partitions(&self, image: ImageIdentity, file: u32) -> usize {
        self.observed
            .get(&(ImageKey::from(image), file))
            .and_then(|list| list.back())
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
        let ((_, last), _) = self
            .observed
            .range((key, u32::MIN)..=(key, u32::MAX))
            .next_back()?;
        let cursor = RearmCursor {
            next: u32::MIN,
            last: *last,
            opened: self.retry_arms,
        };
        self.rearm_opened.insert(key, cursor);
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
            self.rearm_opened.remove(&key);
            return RearmSlice {
                rows: 0,
                rearmed: 0,
                rest: None,
            };
        }
        let files: Vec<u32> = self
            .observed
            .range((key, cursor.next)..=(key, cursor.last))
            .take(limit.saturating_add(1))
            .map(|((_, file), _)| *file)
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
                .birth_retry
                .get(&(key, file))
                .is_some_and(|retry| retry.armed > cursor.opened);
            if !fresh {
                self.rearm_birth_retry((key, file));
            }
            if self.birth_retry.contains_key(&(key, file)) {
                slice.rearmed += 1;
            }
        }
        if slice.rest.is_none() {
            self.rearm_opened.remove(&key);
        }
        slice
    }

    /// Open reseed re-arms the router tracks (tests only).
    #[cfg(test)]
    pub(crate) fn rearm_open_len_for_test(&self) -> usize {
        self.rearm_opened.len()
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
        if self.birth_retry.contains_key(&key) {
            return;
        }
        if self.birth_retry.len() >= self.limits.observed_keys {
            self.sweep_retry_corpse();
        }
        if self.birth_retry.len() < self.limits.observed_keys {
            let armed = self.next_retry_arm();
            self.birth_retry.insert(
                key,
                BirthRetry {
                    first_call: None,
                    armed,
                },
            );
        } else {
            // Fail closed, counted: the Births tail discloses it.
            self.counters.retry_unarmed_at_cap =
                self.counters.retry_unarmed_at_cap.saturating_add(1);
            self.retry_unarmed_undisclosed = self.retry_unarmed_undisclosed.saturating_add(1);
        }
    }

    /// A key first sighted while a reseed re-arm of its image is
    /// open, inside the open span, was not observed when the re-arm
    /// opened: a re-arm run whole at its open would never have
    /// restarted it. Its pre-armed retry (a call routed before the
    /// sighting) therefore keeps that call: restamp it in arm order
    /// so the walk leaves it. A probe, never a walk.
    pub(super) fn leave_sighted_retry_to_open_walk(&mut self, key: (ImageKey, u32)) {
        let Some(walk) = self.rearm_opened.get(&key.0).copied() else {
            return;
        };
        if !(walk.next..=walk.last).contains(&key.1)
            || !self
                .birth_retry
                .get(&key)
                .is_some_and(|retry| retry.armed <= walk.opened)
        {
            return;
        }
        let armed = self.next_retry_arm();
        if let Some(retry) = self.birth_retry.get_mut(&key) {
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
        std::mem::take(&mut self.retry_unarmed_undisclosed)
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
        while self.retry_sweep_budget > 0 {
            let after = match self.retry_sweep_cursor {
                Some(cursor) => self
                    .birth_retry
                    .range((Excluded(cursor), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
                None => None,
            };
            let Some(next) =
                after.or_else(|| self.birth_retry.range(..).next().map(|(key, _)| *key))
            else {
                return;
            };
            self.retry_sweep_budget -= 1;
            self.retry_sweep_cursor = Some(next);
            if !self.observed.contains_key(&next) {
                self.birth_retry.remove(&next);
                return;
            }
        }
    }

    /// Restart the birth retry for a reseed: unlike [`Self::arm_birth_retry`],
    /// a present retry restarts fresh, so a dead incarnation's first
    /// call never spends the new one's offer.
    fn rearm_birth_retry(&mut self, key: (ImageKey, u32)) {
        if self.birth_retry.contains_key(&key) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.birth_retry.get_mut(&key) {
                *retry = BirthRetry {
                    first_call: None,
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
        self.birth_retry.len()
    }

    /// The next arm in arm order.
    fn next_retry_arm(&mut self) -> u64 {
        self.retry_arms = self.retry_arms.saturating_add(1);
        self.retry_arms
    }

    /// Record a successful admitted mint: later admissions for the
    /// key stay plain continuations, so at most one birth per key
    /// ever reaches the seal. Infallible by construction: the key
    /// left the pending set at its observation, so the union never
    /// exceeds the cap by more than the in-flight note.
    pub(crate) fn note_minted(&mut self, image: ImageIdentity, file: u32) {
        self.admitted_minted.insert((ImageKey::from(image), file));
    }

    /// Resume every key's re-offer budget by one spend, once per
    /// scan pass. Budgets resume per pass (owner rule): a stuck key's
    /// re-offers pause while spent, then retry at one evict per pass
    /// instead of wedging the lane on futile retries forever. The
    /// per-key outstanding cap never rises (spends still stop at
    /// three); only time repays them.
    pub(crate) fn resume_reoffer_budgets(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        self.reoffer_pass = self.reoffer_pass.saturating_add(1);
        let floor = ImageKey { cookie: 0, exec: 0 };
        // Only entries falling due this pass: one index row each,
        // so a pass costs the repayments it makes, never the table.
        let due: Vec<(u64, ImageKey, u32)> = self
            .reoffer_expiry
            .range((
                Unbounded,
                Excluded((self.reoffer_pass.saturating_add(1), floor, u32::MIN)),
            ))
            .map(|(row, _)| *row)
            .collect();
        for row in due {
            self.reoffer_expiry.remove(&row);
            self.birth_reoffers.remove(&(row.1, row.2));
        }
    }

    /// Start one scan pass of router bookkeeping: refill the at-cap
    /// retry sweep budget and repay one re-offer spend per key. The
    /// capture calls this once per scan pass.
    pub(crate) fn begin_scan_pass(&mut self) {
        self.retry_sweep_budget = RETRY_SWEEP_PER_PASS;
        self.resume_reoffer_budgets();
    }

    /// Outstanding re-offer spends of one tabled key at this pass.
    pub(super) fn reoffer_spent(&self, key: &(ImageKey, u32)) -> u8 {
        self.birth_reoffers.get(key).map_or(0, |spend| {
            u8::try_from(spend.due.saturating_sub(self.reoffer_pass)).unwrap_or(u8::MAX)
        })
    }

    /// Drop one key's re-offer entry together with its expiry row.
    pub(super) fn drop_reoffer(&mut self, key: &(ImageKey, u32)) {
        if let Some(spend) = self.birth_reoffers.remove(key) {
            self.reoffer_expiry.remove(&(spend.due, key.0, key.1));
        }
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
            || self.faulted.contains(&key)
            || !self.observed.contains_key(&key)
        {
            return false;
        }
        let spent = self.reoffer_spent(&key);
        if spent >= MAX_BIRTH_REOFFERS_PER_KEY
            || (spent == 0 && self.birth_reoffers.len() >= self.limits.observed_keys)
        {
            return false;
        }
        // One more spend repays one pass later: move the key's due
        // pass (and its expiry row) out by one.
        let due = self
            .reoffer_pass
            .saturating_add(u64::from(spent))
            .saturating_add(1);
        self.drop_reoffer(&key);
        self.birth_reoffers.insert(key, ReofferSpend { due });
        self.reoffer_expiry.insert((due, key.0, key.1), ());
        let evicted = self
            .observed
            .remove(&key)
            .expect("observed presence checked");
        #[cfg(test)]
        self.meter_router_visits(evicted.back().map_or(0, |o| o.partitions.len()));
        let ids: Vec<_> = evicted
            .back()
            .into_iter()
            .flat_map(|o| o.partitions.iter().filter_map(|(_, id)| *id))
            .collect();
        if !ids.is_empty() {
            self.observation_losses.push(ObservationLoss {
                image,
                file_slot: file,
                ids,
            });
        }
        self.ranges -= evicted.iter().map(|o| o.ranges.len()).sum::<usize>();
        self.absent.remove(&key);
        self.birth_retry.remove(&key);
        self.drop_carry(&key);
        self.admitted_minted.remove(&key);
        self.admitted_pending.remove(&key);
        self.birth_reoffer_cooldown.insert(key);
        self.counters.observed_evictions = self.counters.observed_evictions.saturating_add(1);
        self.debug_check_absent_subset();
        true
    }

    /// Consume the one-observation birth cooldown a re-offer
    /// eviction armed for this key. The capture calls this at
    /// the key's first re-observation and withholds that
    /// observation's birth cut when it returns true.
    pub(crate) fn take_birth_reoffer_cooldown(&mut self, image: ImageIdentity, file: u32) -> bool {
        self.birth_reoffer_cooldown
            .remove(&(ImageKey::from(image), file))
    }

    /// A continued observation for a marked key reports
    /// `AdmittedFirst` and consumes the mark; the mint site records
    /// the success with `note_minted`, while a failed mint leaves
    /// the key unminted so the next admission re-marks it.
    pub(super) fn continued_outcome(&mut self, key: (ImageKey, u32)) -> ObserveOutcome {
        if self.admitted_pending.remove(&key) {
            self.counters.admitted_first = self.counters.admitted_first.saturating_add(1);
            ObserveOutcome::AdmittedFirst
        } else {
            ObserveOutcome::Continued
        }
    }

    /// Admitted-mint telemetry for the stop disclosure: observations
    /// that reported `AdmittedFirst`, and keys whose birth attached.
    /// Counts only.
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        (self.counters.admitted_first, self.admitted_minted.len())
    }

    /// Diagnostic-only mark funnel beside [`Self::admitted_mint_counts`]:
    /// mark attempts, duplicate refusals, cap refusals, and binding
    /// misses. Counts only.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        (
            self.counters.marks_attempted,
            self.counters.marks_refused_dup,
            self.counters.marks_refused_cap,
            self.counters.admission_binding_miss,
        )
    }
}
