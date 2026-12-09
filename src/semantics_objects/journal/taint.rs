//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

/// Why one image was tainted: an ingest contradiction, a
/// negative-only invalidation, a sighting failure, an
/// other-caller refusal, or a seal-time claim gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaintCause {
    Contradiction(JournalContradiction),
    NegativeOnlyInvalidated,
    SightingFailure,
    OtherCallerRefused,
    ClaimAmbiguity,
    ClaimUnmatched,
    UnclaimedInvalidation,
}

impl TaintCause {
    /// Frozen snake_case name for diagnostics.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Contradiction(kind) => kind.label(),
            Self::NegativeOnlyInvalidated => "negative_only_invalidated",
            Self::SightingFailure => "sighting_failure",
            Self::OtherCallerRefused => "other_caller_refused",
            Self::ClaimAmbiguity => "claim_ambiguity",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::UnclaimedInvalidation => "unclaimed_invalidation",
        }
    }
}

/// Diagnostic-only ingest-taint telemetry: contradiction counts by
/// kind plus the first taint's cause. Global counts and one frozen
/// label only — no image identities; disclosed beside the stop
/// line while stage timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalContradictionDiagnosis {
    pub(crate) duplicate_begin: u64,
    pub(crate) terminal_before_begin: u64,
    pub(crate) duplicate_terminal: u64,
    pub(crate) sequence_regression: u64,
    pub(crate) no_end_completed: u64,
    pub(crate) end_begin_mismatch: u64,
    pub(crate) call_and_end: u64,
    pub(crate) ambiguous_return: u64,
    pub(crate) floor_exhausted: u64,
    pub(crate) refused_overflow: u64,
    pub(crate) unclosed_endpoint: u64,
    pub(crate) negative_only_invalidated: u64,
    pub(crate) sighting_failure: u64,
    pub(crate) other_caller_refused: u64,
    pub(crate) claim_ambiguity: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) unclaimed_invalidation: u64,
    /// Total contradiction events, including re-taints of one image.
    pub(crate) events: u64,
    pub(crate) first_cause: &'static str,
}

impl Default for JournalContradictionDiagnosis {
    fn default() -> Self {
        Self {
            duplicate_begin: 0,
            terminal_before_begin: 0,
            duplicate_terminal: 0,
            sequence_regression: 0,
            no_end_completed: 0,
            end_begin_mismatch: 0,
            call_and_end: 0,
            ambiguous_return: 0,
            floor_exhausted: 0,
            refused_overflow: 0,
            unclosed_endpoint: 0,
            negative_only_invalidated: 0,
            sighting_failure: 0,
            other_caller_refused: 0,
            claim_ambiguity: 0,
            claim_unmatched: 0,
            unclaimed_invalidation: 0,
            events: 0,
            first_cause: "none",
        }
    }
}

impl JournalContradictionDiagnosis {
    pub(crate) fn note(&mut self, cause: TaintCause) {
        self.events = self.events.saturating_add(1);
        if self.first_cause == "none" {
            self.first_cause = cause.label();
        }
        match cause {
            TaintCause::Contradiction(JournalContradiction::DuplicateBegin) => {
                self.duplicate_begin = self.duplicate_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin) => {
                self.terminal_before_begin = self.terminal_before_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::DuplicateTerminal) => {
                self.duplicate_terminal = self.duplicate_terminal.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::SequenceRegression) => {
                self.sequence_regression = self.sequence_regression.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::NoEndCompleted) => {
                self.no_end_completed = self.no_end_completed.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch) => {
                self.end_begin_mismatch = self.end_begin_mismatch.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::CallAndEnd) => {
                self.call_and_end = self.call_and_end.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::AmbiguousReturn) => {
                self.ambiguous_return = self.ambiguous_return.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::FloorExhausted) => {
                self.floor_exhausted = self.floor_exhausted.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::RefusedOverflow) => {
                self.refused_overflow = self.refused_overflow.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint) => {
                self.unclosed_endpoint = self.unclosed_endpoint.saturating_add(1);
            }
            TaintCause::NegativeOnlyInvalidated => {
                self.negative_only_invalidated = self.negative_only_invalidated.saturating_add(1);
            }
            TaintCause::SightingFailure => {
                self.sighting_failure = self.sighting_failure.saturating_add(1);
            }
            TaintCause::OtherCallerRefused => {
                self.other_caller_refused = self.other_caller_refused.saturating_add(1);
            }
            TaintCause::ClaimAmbiguity => {
                self.claim_ambiguity = self.claim_ambiguity.saturating_add(1);
            }
            TaintCause::ClaimUnmatched => {
                self.claim_unmatched = self.claim_unmatched.saturating_add(1);
            }
            TaintCause::UnclaimedInvalidation => {
                self.unclaimed_invalidation = self.unclaimed_invalidation.saturating_add(1);
            }
        }
    }
}

impl JournalAdapter {
    /// Record one image taint irreversibly (provenance plus the
    /// mark), without dropping anything: returns whether the mark
    /// is new. A later seal already refuses the image once the mark
    /// lands; entry removal follows through a bounded drain. The
    /// synchronous [`Self::taint_image`] below marks then drains
    /// inline for its existing callers. `evidence` is `Some` wiped
    /// ordinal for contradictions on void-released invocations and
    /// `None` for unknown effects (permanent); re-taints combine
    /// (permanent sticks, ordinals take the maximum).
    pub(super) fn taint_image_mark(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
        evidence: Option<u64>,
    ) -> bool {
        self.contradictions.note(cause);
        if cause == TaintCause::OtherCallerRefused {
            // A shed-taint is lift-eligible only when it lands on a
            // never-tainted image: a shed after a contradiction must
            // not gain eligibility. Past the provenance cap the taint
            // lands but never lifts (fail closed).
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence);
                return false;
            }
            if self.shed_only_taints.len() < self.limits.image_sightings {
                self.shed_only_taints.insert(image);
            }
        } else {
            // Any non-shed taint promotes to permanent, including a
            // re-taint of a shed-tainted image still inside its grace.
            self.shed_only_taints.remove(&image);
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence);
                return false;
            }
        }
        self.note_image_taint_at(image, evidence);
        true
    }

    /// Taint one image for unknown effects (permanent: never lifts).
    /// Callers evidencing explicitly voided history (a contradiction
    /// on a void-released invocation) use [`Self::taint_image_at`].
    pub(super) fn taint_image(&mut self, image: (u64, u64), cause: TaintCause) {
        self.taint_image_at(image, cause, None);
    }

    /// Taint one image: `Some` wiped ordinal for contradictions on
    /// void-released invocations (lifts once fenced), `None` for
    /// unknown effects (permanent).
    pub(super) fn taint_image_at(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
        evidence: Option<u64>,
    ) {
        if !self.taint_image_mark(image, cause, evidence) {
            return;
        }
        self.taint_image_drain(image);
    }

    /// Evidence for a contradiction on one native invocation: the
    /// wiped ordinal when the latest void released it (re-presented
    /// voided history evidences the explicitly voided window),
    /// `None` (permanent) otherwise.
    pub(super) fn contradiction_evidence(&self, native: JournalNativeKey) -> Option<u64> {
        self.void_wiped.get(&native).copied()
    }

    /// Drop one tainted image's staged rows (the synchronous drain for
    /// [`Self::taint_image_at`]).
    pub(super) fn taint_image_drain(&mut self, image: (u64, u64)) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        // Opens dropped by this taint leave their terminals
        // expected-absent: record their keys so the unmatched
        // terminals do not promote a shed-taint to permanent. The
        // stored function lets a later lift purge state-changing
        // absences (their terminals must still taint).
        let dropped_keys: Vec<(JournalNativeKey, u32)> = self
            .open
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
        self.note_seal_apply_visits(self.refused.len().saturating_mul(2));
        let dropped: Vec<RefusedBegin> = self
            .refused
            .iter()
            .filter(|refused| refused.image == image)
            .copied()
            .collect();
        self.refused.edit().retain(|refused| refused.image != image);
        #[cfg(test)]
        self.note_seal_apply_visits(dropped.len());
        for refused in &dropped {
            self.retained_refused_dec(refused);
        }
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
        if *self.taint_overflow || !self.tainted_images.contains(&image) {
            return;
        }
        if !self.shed_only_taints.contains(&image) {
            return;
        }
        if !self.lifted_images.contains(&image)
            && self.lifted_images.len() >= self.limits.image_sightings
        {
            return;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.lifted_images.insert(image);
        // The lift keeps neutral absences but purges state-changing
        // ones: a destroy that outlived the taint is unattributed
        // state change, so its terminal must still taint (fail
        // closed) instead of riding the lift into a clean image.
        self.derived_absent.retain(|(absent_image, _), function| {
            *absent_image != image || disposes_unclaimable_original(*function)
        });
        self.claims_prune_dirty = true;
    }

    /// Whether this image's shed-taint lifted on timely binding, so a
    /// novelty-broken Exec birth may fall back to attach-observed
    /// above its unattributed pre-bind sheds. Only `untaint_shed_image`
    /// grants this; voids, absences and contradiction taints never do.
    pub(crate) fn shed_taint_lifted(&self, image: (u64, u64)) -> bool {
        self.lifted_images.contains(&image)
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
    pub(super) fn note_derived_absence(
        &mut self,
        image: (u64, u64),
        key: JournalNativeKey,
        function: u32,
    ) {
        if self.derived_absent.len() < self.limits.open_calls {
            self.derived_absent.insert((image, key), function);
        }
    }

    /// Consume one expected-absent terminal: the released call's
    /// function when this image's key was recorded derived-absent.
    /// A second terminal for one key finds nothing and promotes
    /// (genuinely duplicative).
    pub(super) fn take_derived_absence(
        &mut self,
        image: (u64, u64),
        key: JournalNativeKey,
    ) -> Option<u32> {
        self.derived_absent.remove(&(image, key))
    }

    /// Refuse an image S1 proved to be another caller's (its calls shed
    /// unrouted while every bound key has a different image): its staged
    /// entries drop, its later records refuse, and a later birth or
    /// attestation for it refuses as tainted, so it never enters Joint
    /// with a hole. An image the journal already keys is left alone (fail
    /// closed: its staging keeps holding the seal). Returns whether the
    /// image is refused.
    pub(crate) fn refuse_other_caller_image(&mut self, image: (u64, u64)) -> bool {
        if self.image_keys.contains_key(&image) {
            return false;
        }
        // Shed history is observed-but-unattributed
        // (attach-observed-like), so a void fencing it lifts the
        // quarantine for fresh births above; timely binding still
        // lifts through `untaint_shed_image`.
        let evidence = self.consumed_through;
        self.taint_image_at(image, TaintCause::OtherCallerRefused, Some(evidence));
        true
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
        if self.image_taint_blocks(image, *self.voided_through) {
            return false;
        }
        let Some(sighting) = self.sightings.get(&image) else {
            return false;
        };
        sighting
            .first_affecting
            .is_none_or(|at| at <= *self.voided_through)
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
    /// subjects are unknown effects: the taint never lifts.
    pub(super) fn promote_image_taint(&mut self, image: (u64, u64)) {
        self.shed_only_taints.remove(&image);
        self.note_image_taint_at(image, None);
    }

    /// Record only the irreversible image evidence. A raw batch marks
    /// its images together, then disposes the existing bounded staging
    /// once. Past the retention cap this publishes the refusal
    /// (overflow latch plus dropped sighting, so seals refuse at once)
    /// and enqueues the image's key marks for the bounded drain: no
    /// per-key scan runs here. Re-taints combine: permanent sticks,
    /// wiped ordinals take the maximum.
    pub(super) fn note_image_taint_at(&mut self, image: (u64, u64), evidence: Option<u64>) {
        if !self.tainted_images.contains(&image)
            && self.tainted_images.len() >= self.limits.image_sightings
        {
            if !*self.taint_overflow {
                *self.taint_overflow.edit() = true;
                self.claims_prune_dirty = true;
            }
            if self.sightings.edit().remove(&image).is_some() {
                self.claims_prune_dirty = true;
            }
            if self.image_keys.contains_key(&image) {
                self.taint_overflow_pending.entry(image).or_insert(0);
            }
            return;
        }
        if self.tainted_images.edit().insert(image) {
            self.claims_prune_dirty = true;
        }
        self.taint_evidence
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
    pub(super) fn image_taint_blocks(&self, image: (u64, u64), fence: u64) -> bool {
        if !self.tainted_images.contains(&image) {
            return *self.taint_overflow && !self.sightings.contains_key(&image);
        }
        if fence == 0 {
            return true;
        }
        !self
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
    pub(super) fn lift_fenced_image_taint(&mut self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        let lifts = *self.voided_through > 0
            && self
                .taint_evidence
                .get(&image)
                .is_some_and(|evidence| evidence.is_some_and(|at| at <= *self.voided_through));
        if !lifts {
            return false;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
        self.claims_prune_dirty = true;
        true
    }

    /// Every lift to a clean image keeps only neutral absences: a
    /// tainted image excuses any released terminal, but on a clean one
    /// an excused ABANDON consumes blindly, so a state-changing absence
    /// (a dropped or pre-grant-released open that outlived the taint)
    /// must still promote instead of riding the lift.
    pub(super) fn purge_state_changing_absences(&mut self, image: (u64, u64)) {
        self.derived_absent.retain(|(absent_image, _), function| {
            *absent_image != image || disposes_unclaimable_original(*function)
        });
    }

    /// Whether taint-overflow key marks are still owed.
    pub(crate) fn has_taint_overflow_pending(&self) -> bool {
        !self.taint_overflow_pending.is_empty()
    }

    /// Mark one slice of owed taint-overflow keys past the adapter
    /// cursor: each marked key charges one unit, the image cursor
    /// and per-image indices persist across yields, and completed
    /// images leave the pending set. Marks are idempotent (tainted
    /// sticks) and the refusal already published at enqueue, so
    /// yielding and resuming never double-applies and seals refuse
    /// throughout the drain. Returns true when nothing is owed.
    pub(crate) fn drain_taint_overflow_slice(&mut self, budget: &mut usize) -> bool {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        while !self.taint_overflow_pending.is_empty() {
            let Some(paid) = credit.pay() else {
                #[cfg(test)]
                self.harvest_recovery_units(&credit);
                return false;
            };
            self.taint_overflow_step(paid);
        }
        self.taint_overflow_after = None;
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        true
    }

    /// Test-only synchronous raw refusal: the production refusal plus
    /// its deferred rejection run to completion and filled in.
    #[cfg(test)]
    pub(super) fn refuse_disposed_raw(
        &mut self,
        model: &mut ObjectSemantics,
        images: impl Iterator<Item = (u64, u64)>,
        unlocalized: bool,
        gap: JournalGap,
    ) -> SealFailure {
        let mark = self.rejection_mark();
        let failure = self.refuse_disposed_raw_deferred(model, images, unlocalized, gap);
        self.complete_rejection_now(model, mark, failure)
    }

    /// Negative-only transition for original raw records lacking object
    /// admission. Snapshot retained domains before model loss/key refusal;
    /// never infer completion or a finite provider-effects upper bound.
    /// An unlocalized refusal publishes its stream invalidation at once
    /// and defers its per-row work (preserve, refuse every key, wipe,
    /// the all-key scope) to one rejection the negative audit frame (or
    /// the next Idle void) drives through its budget.
    pub(super) fn refuse_disposed_raw_deferred(
        &mut self,
        model: &mut ObjectSemantics,
        images: impl Iterator<Item = (u64, u64)>,
        unlocalized: bool,
        gap: JournalGap,
    ) -> SealFailure {
        if unlocalized {
            self.invalidated = true;
            let ticket = self.issue_rejection(RecoveryMode::RefuseAll, true, None);
            let mut failure = SealFailure {
                take_failed: None,
                scope: SealFailure::deferred_scope(),
                gap,
                effects: ObjectEffects::default(),
                h3_voided: None,
                fence: None,
            };
            if !self.settle_inline(model, ticket, &mut failure) {
                self.raw_rejection = Some(ticket);
            }
            return failure;
        }
        for image in images {
            self.promote_image_taint(image);
        }
        // Image taint changes no key identity or era. The affected
        // domains (every key on a tainted image, in key order) are
        // collected by the cursor as it refuses them; the tainted
        // images' staged rows and claims then drop, one row per unit.
        let ticket = self.issue_rejection(RecoveryMode::LocalRaw, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        if !self.settle_inline(model, ticket, &mut failure) {
            self.raw_rejection = Some(ticket);
        }
        failure
    }

    /// Ruling O6-2b: dispose a pre-key quantum's still-open calls as
    /// counted loss instead of a permanent taint. Each open call's
    /// terminal becomes expected-absent (excused while its image is
    /// quarantined, and only for neutral clean returns once it is
    /// clean), and each image with an open call is quarantined with
    /// `evidence` (the disposal's own fence) instead of permanently, so
    /// the next admission that binds above the fence lifts it and the
    /// image re-enters Joint on fresh proof. The exact per-image counts
    /// ride the disposition for the typed disclosure.
    pub(super) fn refuse_pregrant_disposed_raw(
        &mut self,
        model: &mut ObjectSemantics,
        open: &[((u64, u64), JournalNativeKey, u32)],
        evidence: u64,
        gap: JournalGap,
    ) -> SealFailure {
        for &(image, key, function) in open {
            self.note_derived_absence(image, key, function);
            self.note_image_taint_at(image, Some(evidence));
        }
        let ticket = self.issue_rejection(RecoveryMode::LocalRaw, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        if !self.settle_inline(model, ticket, &mut failure) {
            self.raw_rejection = Some(ticket);
        }
        failure
    }

    /// Test-only: whether the image's quarantine lifts at the current
    /// void fence (clean, or evidence at or below it).
    #[cfg(test)]
    /// Test-only: mark one retained open original as an S1-only subject
    /// of its image's unminted base key (the pre-grant shape the scoped
    /// recovery meets: `binding_scoped_key` falls back to incarnation 0
    /// when the binding never minted a key). Returns that key's image.
    #[cfg(test)]
    pub(crate) fn pose_unminted_s1only_subject_for_test(
        &mut self,
        native: JournalNativeKey,
    ) -> (u64, u64) {
        let tag = self
            .resource_producers
            .as_ref()
            .map_or(0, |producers| producers.native_domain().journal_tag());
        let mut entry = self.open.get_mut(&native).expect("retained original");
        let key = JournalDomainKey {
            domain_tag: tag,
            caller: 0,
            cookie: entry.image.0,
            exec: entry.image.1,
            router: 0,
            incarnation: 0,
        };
        entry.s1only_subject = Some(key);
        self.s1only_open.insert(native);
        assert!(!self.keys.contains_key(&key), "the subject key is unminted");
        key.image()
    }

    /// Test-only: the image taint's recorded evidence (None: no taint
    /// entry; Some(None): permanent).
    #[cfg(test)]
    pub(crate) fn taint_evidence_for_test(&self, image: (u64, u64)) -> Option<Option<u64>> {
        self.taint_evidence.get(&image).copied()
    }

    pub(crate) fn taint_lifts_at_fence_for_test(&self, image: (u64, u64)) -> bool {
        !self.image_taint_blocks(image, *self.voided_through)
    }
}
