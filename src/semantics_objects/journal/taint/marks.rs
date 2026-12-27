//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/taint.rs

use super::*;

impl JournalAdapter {
    /// Record one image taint irreversibly (provenance plus the
    /// mark), without dropping anything: returns whether the mark
    /// is new. A later seal already refuses the image once the mark
    /// lands; entry removal follows through a bounded drain. The
    /// synchronous [`Self::taint_image`] below marks then drains
    /// inline for its existing callers. `evidence` is `Some` wiped
    /// ordinal for contradictions on void-released invocations and
    /// `None` for unknown effects (unfenced: only the expiry
    /// sweep's finalization removes it); re-taints combine
    /// (unfenced sticks, ordinals take the maximum).
    pub(in crate::semantics_objects::journal) fn taint_image_mark(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
        evidence: Option<u64>,
    ) -> bool {
        self.diagnosis.note_contradiction(cause);
        if cause == TaintCause::OtherCallerRefused {
            // A shed-taint is lift-eligible only when it lands on a
            // never-tainted image: a shed after a contradiction must
            // not gain eligibility. Past the provenance cap the taint
            // lands but never lifts (fail closed).
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence, Some(cause));
                return false;
            }
            if self.taint.shed_only_taints.len() < self.limits.image_sightings {
                self.taint.shed_only_taints.insert(image);
            }
        } else {
            // Any non-shed taint promotes to permanent, including a
            // re-taint of a shed-tainted image still inside its grace.
            self.taint.shed_only_taints.remove(&image);
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence, Some(cause));
                return false;
            }
        }
        self.note_image_taint_at(image, evidence, Some(cause));
        true
    }

    /// Taint one image for unknown effects (permanent until the TTL
    /// quarantine expires: swept after 16 passes, re-tainted on
    /// arrival). Callers evidencing explicitly voided history (a
    /// contradiction on a void-released invocation) use
    /// [`Self::taint_image_at`].
    pub(in crate::semantics_objects::journal) fn taint_image(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
    ) {
        self.taint_image_at(image, cause, None);
    }

    /// Taint one image: `Some` wiped ordinal for contradictions on
    /// void-released invocations (lifts once fenced), `None` for
    /// unknown effects (unfenced: removed only by expiry-sweep
    /// finalization).
    pub(in crate::semantics_objects::journal) fn taint_image_at(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
        evidence: Option<u64>,
    ) {
        // A mark that the fence has passed let records in again: they go
        // with the new mark just as with a first one.
        let blocked = self.image_taint_blocks(image, self.stream.voided_through());
        self.taint_image_mark(image, cause, evidence);
        if !blocked {
            self.taint_image_drain(image);
        }
    }

    /// Evidence for a contradiction on one native invocation: the
    /// wiped ordinal when the latest void released it (re-presented
    /// voided history evidences the explicitly voided window),
    /// `None` (unfenced) otherwise. Budget-trip callers
    /// (FloorExhausted, RefusedOverflow) fall back to the trip
    /// ordinal, so pressure evidences its window and a void past it
    /// lifts the taint; genuine contradictions keep `None`.
    pub(in crate::semantics_objects::journal) fn contradiction_evidence(
        &self,
        native: JournalNativeKey,
    ) -> Option<u64> {
        self.voids.wiped().get(&native).copied()
    }

    /// Drop one tainted image's staged rows (the synchronous drain for
    /// [`Self::taint_image_at`]).
    pub(in crate::semantics_objects::journal) fn taint_image_drain(&mut self, image: (u64, u64)) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open().len());
        // Opens dropped by this taint leave their terminals
        // expected-absent: record their keys so the unmatched
        // terminals do not promote a shed-taint to permanent. The
        // stored function lets a later lift purge state-changing
        // absences (their terminals must still taint).
        let dropped_keys: Vec<(JournalNativeKey, u32)> = self
            .staged
            .open()
            .iter()
            .filter(|(_, entry)| entry.image == image)
            .map(|(key, entry)| (*key, entry.function))
            .collect();
        #[cfg(test)]
        self.note_seal_apply_visits(dropped_keys.len());
        for (key, function) in dropped_keys {
            self.note_derived_absence(image, key, function);
        }
        self.remove_open_where(|_, entry| entry.image == image);
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.refused().len().saturating_mul(2));
        let dropped: Vec<RefusedBegin> = self
            .staged
            .refused()
            .iter()
            .filter(|refused| refused.image == image)
            .copied()
            .collect();

        #[cfg(test)]
        self.note_seal_apply_visits(dropped.len());
        self.staged.drop_refused_of(image, &dropped);
    }

    /// Lift a shed-taint for an image that bound within grace (JK-19b):
    /// its pre-bind sheds were sighted below any future birth cut and
    /// stay first-observed / not attributed, while post-bind history
    /// births normally above them. Only the finalizer calls this, and
    /// only for images it recorded as freshly shed-tainted; taint
    /// overflow states never lift (fail closed). Only shed-only
    /// provenance lifts: a contradiction before or during grace made
    /// the taint permanent, and an old finalizer entry must not
    /// override that. Past the lifted cap the taint stays too (fail
    /// closed). A lifted image is recorded for the Exec-to-attach
    /// birth fallback.
    pub(crate) fn untaint_shed_image(&mut self, image: (u64, u64)) {
        if *self.taint.taint_overflow || !self.taint.tainted_images.contains(&image) {
            return;
        }
        if !self.taint.shed_only_taints.contains(&image) {
            return;
        }
        if !self.taint.lifted_images.contains(&image)
            && self.taint.lifted_images.len() >= self.limits.image_sightings
        {
            return;
        }
        self.taint.tainted_images.edit().remove(&image);
        self.taint.taint_evidence.edit().remove(&image);
        self.taint.shed_only_taints.remove(&image);
        self.taint.lifted_images.insert(image);
        // The lift keeps neutral absences but purges state-changing
        // ones: a destroy that outlived the taint is unattributed
        // state change, so its terminal must still taint (fail
        // closed) instead of riding the lift into a clean image.
        self.taint
            .derived_absent
            .retain(|(absent_image, _), function| {
                *absent_image != image || disposes_unclaimable_original(*function)
            });
        self.claim_store.mark_prune_due();
    }

    /// Whether this image's shed-taint lifted on timely binding, so a
    /// novelty-broken Exec birth may fall back to attach-observed
    /// above its unattributed pre-bind sheds. Only `untaint_shed_image`
    /// grants this; voids, absences and contradiction taints never do.
    pub(crate) fn shed_taint_lifted(&self, image: (u64, u64)) -> bool {
        self.taint.lifted_images.contains(&image)
    }

    /// Record one (image, key) whose terminal is expected-absent
    /// because the journal deliberately released its BEGIN (a taint
    /// refusal/drop, an unclaimable-original disposal, or a void
    /// wipe), with the released call's function ordinal. The arrival
    /// gate checks a descriptor-bearing END's carried function against
    /// it (mismatch taints with EndBeginMismatch); descriptor-less
    /// terminals dispose. The lift purge also keys on function.
    /// Capped at the open-table bound; past the cap the key is not
    /// recorded and its terminal promotes (fail closed).
    pub(in crate::semantics_objects::journal) fn note_derived_absence(
        &mut self,
        image: (u64, u64),
        key: JournalNativeKey,
        function: u32,
    ) {
        if self.taint.derived_absent.len() < self.limits.open_calls {
            self.taint.derived_absent.insert((image, key), function);
        }
    }

    /// Consume one expected-absent terminal: the released call's
    /// function when this image's key was recorded derived-absent.
    /// A second terminal for one key finds nothing and promotes
    /// (genuinely duplicative).
    pub(in crate::semantics_objects::journal) fn take_derived_absence(
        &mut self,
        image: (u64, u64),
        key: JournalNativeKey,
    ) -> Option<u32> {
        self.taint.derived_absent.remove(&(image, key))
    }

    /// Refuse an image S1 proved to be another caller's (its calls shed
    /// unrouted while every bound key has a different image): its staged
    /// entries drop, its later records refuse, and a later birth or
    /// attestation for it refuses as tainted, so it never enters Joint
    /// with a hole. An image the journal already keys is left alone: its
    /// histories end instead ([`Self::end_histories_of`]). Returns whether
    /// the image is refused.
    pub(crate) fn refuse_other_caller_image(&mut self, image: (u64, u64)) -> bool {
        if self.domains.image_keys().contains_key(&image) {
            return false;
        }
        // Shed history is observed-but-unattributed
        // (attach-observed-like), so a void fencing it lifts the
        // quarantine for fresh births above; timely binding still
        // lifts through `untaint_shed_image`. The records of the lost
        // calls are read only after this decision: a void that ended
        // right before them must not lift it, so the evidence is the next
        // position. Without one (`None`) no void lifts it.
        let evidence = self.stream.consumed_through().checked_add(1);
        self.taint_image_at(image, TaintCause::OtherCallerRefused, evidence);
        true
    }

    /// Refuse an image for records that are all read already. Returns whether
    /// the image is refused.
    pub(in crate::semantics_objects::journal) fn refuse_for_read_records(
        &mut self,
        image: (u64, u64),
    ) -> bool {
        if self.domains.image_keys().contains_key(&image) {
            return false;
        }
        let evidence = Some(self.stream.consumed_through());
        self.taint_image_at(image, TaintCause::OtherCallerRefused, evidence);
        true
    }

    /// Whether the journal ever began a key history of this process, under
    /// any program it ran. Without one, nothing the process did can leave a
    /// hole in a history.
    pub(crate) fn has_history_of(&self, task_cookie: u64) -> bool {
        self.domains
            .image_keys()
            .range((task_cookie, 0)..=(task_cookie, u64::MAX))
            .next()
            .is_some()
    }

    /// Whether records of this image are refused now: the image is marked and
    /// no fence has passed the mark.
    pub(crate) fn refusal_stands(&self, image: (u64, u64)) -> bool {
        self.image_taint_blocks(image, self.stream.voided_through())
    }

    /// Whether the refusal is about records that are still to be read.
    pub(crate) fn refused_records_unread(&self, image: (u64, u64)) -> bool {
        let evidence = self.taint.taint_evidence.get(&image).copied().flatten();
        evidence.is_some_and(|at| at > self.stream.consumed_through())
    }

    /// Whether the journal refuses future proof for this image (tainted,
    /// or untracked past taint saturation).
    pub(crate) fn image_refused(&self, image: (u64, u64)) -> bool {
        self.is_tainted(image)
    }

    /// Whether a novelty-broken birth for this image may fall back to
    /// attach-observed for a reseed: the image is clean (never tainted)
    /// and its pre-cut affecting history is fenced (at/below the void
    /// watermark) or absent. Unfenced pre-cut history (no void yet)
    /// never reseeds — the shed-then-bind refusal without a lift stays.
    /// Untracked images never reseed.
    pub(crate) fn novelty_broken_reseed_eligible(&self, image: (u64, u64)) -> bool {
        self.history_begins_by(image, self.stream.voided_through())
    }

    /// The same after a history that ended alone, for its key or for the
    /// successor of its key: what came before is behind the fence of that end.
    /// And for a library that comes beside others: they made the calls before.
    /// Without this, a program started under the capture would never get
    /// another history.
    pub(crate) fn reseed_eligible_after_own_end(&self, proof: &JournalDomainProof) -> bool {
        let fence = self.key_resume_fence(proof.key);
        self.history_begins_by((proof.key.cookie, proof.key.exec), fence)
    }

    fn history_begins_by(&self, image: (u64, u64), fence: u64) -> bool {
        if self.image_taint_blocks(image, self.stream.voided_through()) {
            return false;
        }
        let Some(sighting) = self.domains.sightings().get(&image) else {
            return false;
        };
        sighting.first_affecting.is_none_or(|at| at <= fence)
    }

    /// Promote one image's taint to permanent for independent
    /// raw/original-refusal evidence: shed-only lift eligibility is
    /// revoked first, including for an already shed-tainted image,
    /// then permanent evidence is recorded even when the image already
    /// carries fenced evidence (the combine rule makes it permanent), so
    /// no later void can lift it. Telemetry, bounds and per-key effects
    /// match `note_image_taint_at`, which is idempotent for an image
    /// already tainted. Every refusal path that bypasses `taint_image`
    /// must route through this. Disposed raw content and unowned S1-only
    /// subjects are unknown effects: the taint holds until the TTL
    /// quarantine expires (then re-taints on arrival).
    pub(in crate::semantics_objects::journal) fn promote_image_taint(&mut self, image: (u64, u64)) {
        self.taint.shed_only_taints.remove(&image);
        self.note_image_taint_at(image, None, None);
    }

    /// Record only the irreversible image evidence. A raw batch marks
    /// its images together, then disposes the existing bounded staging
    /// once. Past the retention cap this publishes the refusal
    /// (overflow latch plus dropped sighting, so seals refuse at once)
    /// and enqueues the image's key marks for the bounded drain: no
    /// per-key scan runs here. Re-taints combine: permanent sticks,
    /// wiped ordinals take the maximum.
    pub(in crate::semantics_objects::journal) fn note_image_taint_at(
        &mut self,
        image: (u64, u64),
        evidence: Option<u64>,
        cause: Option<TaintCause>,
    ) {
        if !self.taint.tainted_images.contains(&image)
            && self.taint.tainted_images.len() >= self.limits.image_sightings
        {
            if !*self.taint.taint_overflow {
                *self.taint.taint_overflow.edit() = true;
                self.claim_store.mark_prune_due();
            }
            if self.domains.forget_sighting(image) {
                self.claim_store.mark_prune_due();
            }
            if self.domains.image_keys().contains_key(&image) {
                self.taint.taint_overflow_pending.entry(image).or_insert(0);
            }
            return;
        }
        // TTL choke (r17): every retained taint stamps its pass (and
        // cause when named), so the quarantine expiry covers all mint
        // paths uniformly, restamping on every re-taint. Overflowed
        // (unretained) images skip: no entry exists to expire (fail
        // closed, documented residual).
        let stamp = self.domains.fallback_pass();
        if let Some(previous) = self.taint.taint_passes.insert(image, stamp) {
            self.taint
                .taint_expiry
                .remove(&(previous.saturating_add(TAINT_TTL_PASSES), image));
        }
        self.taint
            .taint_expiry
            .insert((stamp.saturating_add(TAINT_TTL_PASSES), image));
        // A restamp ends the image's place in the drain: its fresh
        // quarantine has not expired, so it waits (still owned, its
        // drops so far carried) and the drain serves the rest.
        if let Some(pending) = self.taint.sweep_pending.remove(&image) {
            *self.taint.sweep_carried.entry(image).or_insert(0) += pending.pruned;
            if self
                .taint
                .sweep_purge_after
                .is_some_and(|(purging, _)| purging == image)
            {
                self.taint.sweep_purge_after = None;
            }
            if self.taint.sweep_pending.is_empty() {
                self.reset_sweep_cursors();
            }
        }
        // A named cause overwrites; an unnamed restamp (promotion)
        // drops the stored cause so the expiry row reads honest
        // `unknown` instead of a stale earlier label.
        if let Some(cause) = cause {
            self.taint.taint_causes.insert(image, cause);
        } else {
            self.taint.taint_causes.remove(&image);
        }
        if self.taint.tainted_images.edit().insert(image) {
            self.claim_store.mark_prune_due();
        }
        self.taint
            .taint_evidence
            .edit()
            .entry(image)
            .and_modify(|kept| {
                *kept = match (*kept, evidence) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                }
            })
            .or_insert(evidence);
    }

    /// Whether the image's taint blocks proof fenced at `fence`: the
    /// image is tainted and its evidence is permanent (unknown
    /// effects) or sits past the fence. A taint evidencing only
    /// fenced voided history lifts: re-presented voided records
    /// contradict only the explicitly lost window, so a birth
    /// at/above the fence proves independent history. Untracked
    /// overflow images always block, as does every taint when no void
    /// ever fenced anything.
    /// Whether one retained taint's pass quarantine expired (r17):
    /// missing stamp fails closed (blocks). Shed-only taints never
    /// expire (JK-19b: shed ⟺ unrouted, so nothing routable resumes;
    /// timely binding still lifts via the shed grace).
    pub(in crate::semantics_objects::journal) fn taint_expired(&self, image: (u64, u64)) -> bool {
        if self.taint.shed_only_taints.contains(&image) {
            return false;
        }
        self.taint
            .taint_passes
            .get(&image)
            .is_some_and(|at| self.domains.fallback_pass().saturating_sub(*at) >= TAINT_TTL_PASSES)
    }

    /// A tainted image blocks until a removal lifts it:
    /// there is no read-time expiry unblock — an expired taint
    /// stays blocked through discovery, drain and finalization,
    /// and only finalization (or an unexpired lift below)
    /// removes it. The void-fence evidence leg stays for live
    /// taints only: per-key fences scope reads for taints the
    /// sweep does not own and whose TTL stands, and the matching
    /// removals agree with exactly that set.
    pub(in crate::semantics_objects::journal) fn image_taint_blocks(
        &self,
        image: (u64, u64),
        fence: u64,
    ) -> bool {
        if !self.taint.tainted_images.contains(&image) {
            return *self.taint.taint_overflow && !self.domains.sightings().contains_key(&image);
        }
        if fence == 0 {
            return true;
        }
        // A sweep-owned or expired taint stays blocked until the
        // sweep records it: both lifts refuse exactly these (lifting
        // would steal the owed record), so the read agrees with them
        // before the evidence leg below may clear a live taint.
        if self.sweep_owns(image) || self.taint_expired(image) {
            return true;
        }
        !self
            .taint
            .taint_evidence
            .get(&image)
            .is_some_and(|evidence| evidence.is_some_and(|at| at <= fence))
    }

    /// Drop a taint quarantine whose voided-history evidence the
    /// global void fence covers, counting the lift. Idempotent.
    /// Permanent taints never remove, and only a globally fenced
    /// taint removes: per-key fences scope the read-only predicate
    /// above, never removal, so one key's fence cannot lift another
    /// key's block.
    pub(in crate::semantics_objects::journal) fn lift_fenced_image_taint(
        &mut self,
        image: (u64, u64),
    ) -> bool {
        if !self.taint.tainted_images.contains(&image) {
            return false;
        }
        // A pending image stays blocked until its bounded sweep
        // finishes (fix3 B2): the drain owns it, so no lift
        // preempts the owed expiry record. An expired-but-
        // undiscovered image likewise belongs to the sweep (D1):
        // lifting it here would steal its owed record.
        if self.sweep_owns(image) || self.taint_expired(image) {
            return false;
        }
        let lifts = self.stream.voided_through() > 0
            && self
                .taint
                .taint_evidence
                .get(&image)
                .is_some_and(|evidence| {
                    evidence.is_some_and(|at| at <= self.stream.voided_through())
                });
        if !lifts {
            return false;
        }
        self.taint.tainted_images.edit().remove(&image);
        self.taint.taint_evidence.edit().remove(&image);
        self.taint.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.diagnosis.note_taint_lift();
        self.claim_store.mark_prune_due();
        true
    }

    /// Every lift to a clean image keeps only neutral absences: a
    /// tainted image excuses any released terminal, but on a clean one
    /// an excused ABANDON consumes blindly, so a state-changing absence
    /// (a dropped or pre-grant-released open that outlived the taint)
    /// must still promote instead of riding the lift.
    pub(in crate::semantics_objects::journal) fn purge_state_changing_absences(
        &mut self,
        image: (u64, u64),
    ) {
        self.taint
            .derived_absent
            .retain(|(absent_image, _), function| {
                *absent_image != image || disposes_unclaimable_original(*function)
            });
    }

    /// Whether taint-overflow key marks are still owed.
    pub(crate) fn has_taint_overflow_pending(&self) -> bool {
        !self.taint.taint_overflow_pending.is_empty()
    }

    /// Drop an image taint a quarantine-end mint supersedes (counted,
    /// idempotent): permanent taints lift here, on new object proof,
    /// because the fresh incarnation converts only its own claimed
    /// post-fence calls in a fresh model domain. The old incarnation
    /// is already ended or dead, so nothing resumes on confused
    /// history; live siblings resume same-domain under seal gating
    /// (their seals fail closed on any confusion). Shed-tainted
    /// images hold no keys and never reach this path.
    pub(in crate::semantics_objects::journal) fn lift_quarantine_ended_taint(
        &mut self,
        image: (u64, u64),
    ) -> bool {
        if !self.taint.tainted_images.contains(&image) {
            return false;
        }
        // A pending image stays blocked until its bounded sweep
        // finishes (fix3 B2): the drain owns it, so the
        // quarantine-end bind waits for the owed expiry record.
        // An expired-but-undiscovered image likewise belongs to
        // the sweep (D1): lifting it here would steal its owed
        // record, and its tainted-era claims would prune
        // uncounted under pressure.
        if self.sweep_owns(image) || self.taint_expired(image) {
            return false;
        }
        if !self.image_taint_blocks(image, self.stream.voided_through()) {
            return false;
        }
        self.taint.tainted_images.edit().remove(&image);
        self.taint.taint_evidence.edit().remove(&image);
        self.taint.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.diagnosis.note_taint_lift();
        self.claim_store.mark_prune_due();
        true
    }

    /// One owed taint-overflow step (paid by the caller): mark the next
    /// key of the image past the adapter cursor, or close that image when
    /// its key list is exhausted. A cursor past every pending image wraps
    /// (no read). Marks are idempotent and the refusal already published
    /// at enqueue, so yielding between steps never double-applies.
    pub(in crate::semantics_objects::journal) fn taint_overflow_step(&mut self, _paid: Paid) {
        loop {
            if self.taint.taint_overflow_pending.is_empty() {
                self.taint.taint_overflow_after = None;
                return;
            }
            let Some((image, at)) = next_after(
                &self.taint.taint_overflow_pending,
                self.taint.taint_overflow_after,
            )
            .map(|(image, at)| (image, *at)) else {
                self.taint.taint_overflow_after = None;
                continue;
            };
            let key = self
                .domains
                .image_keys()
                .get(&image)
                .and_then(|listed| listed.get(at))
                .copied();
            let Some(key) = key else {
                self.taint.taint_overflow_pending.remove(&image);
                self.taint.taint_overflow_after = Some(image);
                if self.taint.taint_overflow_pending.is_empty() {
                    self.taint.taint_overflow_after = None;
                }
                return;
            };
            let lived = self.key_is_live(key);
            self.domains.taint_key(key);
            self.claim_store.note_key_death(lived);
            self.taint.taint_overflow_pending.insert(image, at + 1);
            return;
        }
    }
}
