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
    /// `None` for unknown effects (unfenced: only the expiry
    /// sweep's finalization removes it); re-taints combine
    /// (unfenced sticks, ordinals take the maximum).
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
                self.note_image_taint_at(image, evidence, Some(cause));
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
    pub(super) fn taint_image(&mut self, image: (u64, u64), cause: TaintCause) {
        self.taint_image_at(image, cause, None);
    }

    /// Taint one image: `Some` wiped ordinal for contradictions on
    /// void-released invocations (lifts once fenced), `None` for
    /// unknown effects (unfenced: removed only by expiry-sweep
    /// finalization).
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
    /// `None` (unfenced) otherwise. Budget-trip callers
    /// (FloorExhausted, RefusedOverflow) fall back to the trip
    /// ordinal, so pressure evidences its window and a void past it
    /// lifts the taint; genuine contradictions keep `None`.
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
    /// subjects are unknown effects: the taint holds until the TTL
    /// quarantine expires (then re-taints on arrival).
    pub(super) fn promote_image_taint(&mut self, image: (u64, u64)) {
        self.shed_only_taints.remove(&image);
        self.note_image_taint_at(image, None, None);
    }

    /// Record only the irreversible image evidence. A raw batch marks
    /// its images together, then disposes the existing bounded staging
    /// once. Past the retention cap this publishes the refusal
    /// (overflow latch plus dropped sighting, so seals refuse at once)
    /// and enqueues the image's key marks for the bounded drain: no
    /// per-key scan runs here. Re-taints combine: permanent sticks,
    /// wiped ordinals take the maximum.
    pub(super) fn note_image_taint_at(
        &mut self,
        image: (u64, u64),
        evidence: Option<u64>,
        cause: Option<TaintCause>,
    ) {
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
        // TTL choke (r17): every retained taint stamps its pass (and
        // cause when named), so the quarantine expiry covers all mint
        // paths uniformly, restamping on every re-taint. Overflowed
        // (unretained) images skip: no entry exists to expire (fail
        // closed, documented residual).
        let stamp = self.fallback_pass;
        if let Some(previous) = self.taint_passes.insert(image, stamp) {
            self.taint_expiry
                .remove(&(previous.saturating_add(TAINT_TTL_PASSES), image));
        }
        self.taint_expiry
            .insert((stamp.saturating_add(TAINT_TTL_PASSES), image));
        // A restamp ends the image's place in the drain: its fresh
        // quarantine has not expired, so it waits (still owned, its
        // drops so far carried) and the drain serves the rest.
        if let Some(pending) = self.sweep_pending.remove(&image) {
            *self.sweep_carried.entry(image).or_insert(0) += pending.pruned;
            if self
                .sweep_purge_after
                .is_some_and(|(purging, _)| purging == image)
            {
                self.sweep_purge_after = None;
            }
            if self.sweep_pending.is_empty() {
                self.reset_sweep_cursors();
            }
        }
        // A named cause overwrites; an unnamed restamp (promotion)
        // drops the stored cause so the expiry row reads honest
        // `unknown` instead of a stale earlier label.
        if let Some(cause) = cause {
            self.taint_causes.insert(image, cause);
        } else {
            self.taint_causes.remove(&image);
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
    /// Whether one retained taint's pass quarantine expired (r17):
    /// missing stamp fails closed (blocks). Shed-only taints never
    /// expire (JK-19b: shed ⟺ unrouted, so nothing routable resumes;
    /// timely binding still lifts via the shed grace).
    pub(super) fn taint_expired(&self, image: (u64, u64)) -> bool {
        if self.shed_only_taints.contains(&image) {
            return false;
        }
        self.taint_passes
            .get(&image)
            .is_some_and(|at| self.fallback_pass.saturating_sub(*at) >= TAINT_TTL_PASSES)
    }

    /// A tainted image blocks until a removal lifts it:
    /// there is no read-time expiry unblock — an expired taint
    /// stays blocked through discovery, drain and finalization,
    /// and only finalization (or an unexpired lift below)
    /// removes it. The void-fence evidence leg stays for live
    /// taints only: per-key fences scope reads for taints the
    /// sweep does not own and whose TTL stands, and the matching
    /// removals agree with exactly that set.
    pub(super) fn image_taint_blocks(&self, image: (u64, u64), fence: u64) -> bool {
        if !self.tainted_images.contains(&image) {
            return *self.taint_overflow && !self.sightings.contains_key(&image);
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
        // A pending image stays blocked until its bounded sweep
        // finishes (fix3 B2): the drain owns it, so no lift
        // preempts the owed expiry record. An expired-but-
        // undiscovered image likewise belongs to the sweep (D1):
        // lifting it here would steal its owed record.
        if self.sweep_owns(image) || self.taint_expired(image) {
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

    /// Mint a uses-quorum successor for a binding whose keys all died
    /// (r2-s1): uses-only bindings (pre-existing objects, never
    /// established in-run) can never satisfy the establishing-proof
    /// rules once their genesis key dies, so repeated futile
    /// re-offers mint a fresh live incarnation past the dead latest
    /// instead of wedging forever. Gated (fix2): the stuck binding
    /// resolves by (image, router, caller), never by router alone
    /// (sibling bindings never cross); its latest must exist
    /// (genesis binds healthy without this) and must be dead or
    /// fenced-doomed (a productively live key is proof AGAINST the
    /// mint, never euthanized); the image must be untainted (taints
    /// quarantine first); some void must have fenced history
    /// (post-void eras only); the domain-key budget must admit one
    /// more incarnation; at most one quorum successor mints per
    /// binding per void era. Live keys of the stuck binding retire
    /// through a counted disposal (every orphaned claim counted for
    /// the typed row, never stranded silent). The mint is a re-entry
    /// (continuity seals run; objects stay uncertified until
    /// establishing proof arrives).
    pub(crate) fn mint_uses_successor(
        &mut self,
        image: (u64, u64),
        router: u64,
        caller: Option<u32>,
    ) -> Result<UsesQuorumMint, UsesQuorumRefusal> {
        // Binding resolution (fix2 F5): the stuck binding is the one
        // whose caller files this re-offer. Zero bindings is genesis
        // (binds healthy); more than one domain tag under the same
        // (image, router, caller) refuses rather than crossing.
        let Some(caller) = caller else {
            return Err(UsesQuorumRefusal::NoBinding);
        };
        // One probe into the tag index (fix3 B2), differentially
        // checked against the former full scan on every test mint.
        let triple = (image, router, caller);
        #[cfg(test)]
        debug_assert_eq!(
            self.binding_domain_tags.get(&triple).copied(),
            self.resolve_binding_tag_by_scan(image, router, caller),
            "the tag index matches the image key list"
        );
        let domain_tag = match self.binding_domain_tags.get(&triple).copied() {
            None => return Err(UsesQuorumRefusal::NoBinding),
            Some(DomainTagResolution::Ambiguous) => {
                return Err(UsesQuorumRefusal::AmbiguousBinding);
            }
            Some(DomainTagResolution::Unique(tag)) => tag,
        };
        let base = JournalDomainKey {
            domain_tag,
            caller,
            cookie: image.0,
            exec: image.1,
            router,
            incarnation: 0,
        };
        let Some(latest) = self.binding_incarnations(base).1 else {
            return Err(UsesQuorumRefusal::NoBinding);
        };
        // Budget (fix2 F2): the same domain-keys ceiling as
        // attestation — the mint fails closed instead of exhausting
        // the population the normal path protects.
        if self.keys.len() >= self.limits.domain_keys {
            return Err(UsesQuorumRefusal::KeysExhausted);
        }
        if self.image_taint_blocks(image, *self.voided_through) {
            return Err(UsesQuorumRefusal::TaintedImage);
        }
        if *self.voided_through == 0 {
            return Err(UsesQuorumRefusal::Voidless);
        }
        // Proof (fix2 F1): a capacity retry is not proof the key is
        // dead (the disclosure already withholds those); even here,
        // only a dead or fenced-doomed latest mints. A productively
        // live latest (live-flagged, no fallback fence) refuses: the
        // key survives and its claims still convert.
        let live_latest = self.key_is_live(latest);
        let fenced_doomed = live_latest
            && self
                .death_marks
                .get(&latest)
                .is_some_and(|marks| marks.fallback.is_some());
        if live_latest && !fenced_doomed {
            return Err(UsesQuorumRefusal::HealthyLive);
        }
        // One quorum successor per binding per void era (fix2 F2):
        // while our own mint is still the live latest of this era,
        // another mint would just churn. A proven-dead prior (or a
        // new void era) re-arms.
        if live_latest
            && self
                .quorum_mints
                .get(&base)
                .is_some_and(|(incarnation, era)| {
                    *incarnation == latest.incarnation && *era == *self.voided_through
                })
        {
            return Err(UsesQuorumRefusal::AlreadyMinted);
        }
        let key = JournalDomainKey {
            incarnation: latest.incarnation.saturating_add(1),
            ..latest
        };
        // E3/QE races stay safe: the keys.contains guard lets exactly
        // one mint win.
        if self.keys.contains_key(&key) {
            return Err(UsesQuorumRefusal::KeyExists);
        }
        // Counted retirement (fix2 F1): era-end every live key of
        // THIS binding only (sibling bindings keep theirs), counting
        // each retired key's unconsumed claims for the typed row.
        // Converted claims already left the store via consume_claim;
        // refused begins live in their own image-keyed population and
        // stay counted there; what the store still holds under a
        // retired key is unconverted opens plus end-awaiting calls.
        // Only the latest incarnation can be live (the binding
        // index's test oracle proves the scan equivalent on every
        // call), so the doomed set is the live latest or nothing —
        // no history walk (fix3 B2).
        let doomed: Option<JournalDomainKey> = live_latest.then_some(latest);
        let mut retired = 0usize;
        let mut orphaned_claims = 0usize;
        if let Some(old) = doomed {
            // One probe into the per-key claim index (fix3 B2),
            // differentially checked against the former full scan
            // on every test mint.
            #[cfg(test)]
            debug_assert_eq!(
                self.claims_by_key.get(&old).copied().unwrap_or(0),
                self.orphaned_claims_by_scan(&old),
                "the per-key claim index matches the claim store"
            );
            orphaned_claims =
                orphaned_claims.saturating_add(self.claims_by_key.get(&old).copied().unwrap_or(0));
            if let Some(state) = self.keys.edit().get_mut(&old) {
                state.era_ended = true;
            }
            self.note_ended_mark(old);
            retired += 1;
        }
        if retired > 0 {
            self.claims_prune_dirty = true;
        }
        self.keys.edit().insert(key, JournalDomainState::default());
        self.image_keys
            .edit()
            .entry((key.cookie, key.exec))
            .or_default()
            .push(key);
        let slot = self.binding_latest.entry(base).or_insert(key);
        if key.incarnation >= slot.incarnation {
            *slot = key;
        }
        self.note_binding_domain_tag(key);
        self.quorum_mints
            .insert(base, (key.incarnation, *self.voided_through));
        self.reentry_uses_quorums = self.reentry_uses_quorums.saturating_add(1);
        Ok(UsesQuorumMint {
            key,
            retired,
            orphaned_claims,
        })
    }

    /// Drop every retained taint whose pass quarantine expired (r17),
    /// pruning its tainted era's unconsumed claims (they confused the
    /// window; their calls stay S1-counted, never double-converted)
    /// and returning one typed record per expiry for the gap row.
    /// Fix2: only claims filed while the image was still quarantined
    /// prune (filed within the TTL after the taint stamp). Fresh
    /// claims filed during the first post-expiry Claiming phase —
    /// which production runs before this Births-phase sweep — survive
    /// with their `filed_pass` at/after the expiry, so the sweep must
    /// not delete them (deleting them re-taints as a surprise and
    /// re-wedges the lane the expiry was meant to end).
    /// Fix3 B2: the sweep spends one 64-unit slice per pass
    /// (discovery, prune, purge, finalization each pay per element)
    /// and resumes across passes via ordered cursors; an image stays
    /// blocked until its drain completes and records.
    pub(crate) fn sweep_expired_taints(&mut self, budget: &mut usize) -> Vec<ExpiredImageTaint> {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        let mut out = Vec::new();
        let fallback = self.fallback_pass;
        // Discovery: due expiry rows join the pending set (one unit
        // per popped row; a pass with nothing due spends nothing).
        // Runs only while nothing pends: the drain owns the slice
        // once an expiry is found. A popped row whose image lifted
        // or never expires (shed-only) drops; a carried image
        // rejoins with its earlier drops.
        if self.sweep_pending.is_empty() {
            while let Some(&(due, image)) = self.taint_expiry.first() {
                if due > fallback {
                    break;
                }
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                self.taint_expiry.pop_first();
                if !self.tainted_images.contains(&image) {
                    self.sweep_carried.remove(&image);
                    continue;
                }
                if !self.taint_expired(image) {
                    continue;
                }
                let quarantined_at = self.taint_passes.get(&image).copied().unwrap_or(fallback);
                self.sweep_pending.insert(
                    image,
                    SweepPendingTaint {
                        cause: self.taint_causes.get(&image).copied(),
                        quarantined_at,
                        pruned: self.sweep_carried.remove(&image).unwrap_or(0),
                    },
                );
            }
        }
        // Prune: one claim-store cycle serves every pending image
        // (one unit per identity, key and claim examined). Fresh
        // claims (filed at/after their image's expiry) survive;
        // tainted-era claims drop, counted per image.
        if !self.sweep_pending.is_empty() && !self.sweep_prune_done {
            let done = self.sweep_prune_pending_slice(&mut credit);
            if !done {
                return out;
            }
            self.sweep_prune_done = true;
        }
        // Finalize: each pruned image unblocks and records with
        // its exact pruned count, once one finalization unit paid
        // and its purge completed (one unit per entry; fix3 B2:
        // co-expired images pace across slices, ≤64 records per
        // slice, resuming next pass). A restamp takes its image
        // out of the drain at stamp time (carried with its drops
        // so far, still owned, rejoining when its new expiry row
        // comes due), so the head here is always expired and
        // nothing waits behind a live quarantine; old-stamp drops
        // are a subset of new-stamp drops, so no drop ever loses
        // its row. The carry branch below is the defensive twin
        // of that stamp-time move.
        while self.sweep_prune_done && !self.sweep_pending.is_empty() {
            let (&image, _) = self.sweep_pending.first_key_value().expect("pending image");
            debug_assert!(
                self.tainted_images.contains(&image),
                "pending images leave the tainted set only here"
            );
            if !self.tainted_images.contains(&image) {
                // Lifted mid-drain: the quarantine the prune
                // served is gone, so no row is owed — drop the
                // stale entry (one paid unit) and serve next.
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                self.sweep_pending.remove(&image);
                if self.sweep_pending.is_empty() {
                    self.reset_sweep_cursors();
                }
                continue;
            }
            let quarantined_at = self
                .sweep_pending
                .get(&image)
                .expect("pending image")
                .quarantined_at;
            if self.taint_passes.get(&image).copied() != Some(quarantined_at)
                || !self.taint_expired(image)
            {
                // A live quarantine never holds the drain: carry
                // the image (one paid unit) until its expiry row
                // comes due, and serve the next.
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                let pending = self.sweep_pending.remove(&image).expect("pending image");
                *self.sweep_carried.entry(image).or_insert(0) += pending.pruned;
                if self
                    .sweep_purge_after
                    .is_some_and(|(purging, _)| purging == image)
                {
                    self.sweep_purge_after = None;
                }
                if self.sweep_pending.is_empty() {
                    self.reset_sweep_cursors();
                }
                continue;
            }
            // One unit per finalized image, paid when its purge
            // starts fresh (a yielded purge resumes free, so each
            // image pays exactly once per drain).
            if self.sweep_purge_after.is_none() {
                let Some(_unit) = credit.pay() else {
                    return out;
                };
            }
            if !self.sweep_purge_pending_slice(&mut credit, image) {
                return out;
            }
            // This image purged: the next image starts its range
            // fresh (a stale floor would skip its low natives).
            self.sweep_purge_after = None;
            let pending = self.sweep_pending.remove(&image).expect("pending image");
            self.tainted_images.edit().remove(&image);
            self.taint_evidence.edit().remove(&image);
            self.taint_causes.remove(&image);
            self.taint_passes.remove(&image);
            self.shed_only_taints.remove(&image);
            self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
            self.claims_prune_dirty = true;
            out.push(ExpiredImageTaint {
                image,
                cause: pending.cause,
                pruned_claims: pending.pruned,
                pass: self.fallback_pass,
            });
            if self.sweep_pending.is_empty() {
                self.reset_sweep_cursors();
            }
        }
        out
    }

    /// Restart the drain's prune and purge cursors once nothing
    /// pends (the next pending set starts a fresh cycle).
    fn reset_sweep_cursors(&mut self) {
        self.sweep_claims_after = None;
        self.sweep_claim_key_after = None;
        self.sweep_prune_done = false;
        self.sweep_purge_after = None;
    }

    /// Whether the expiry sweep owes this image a record: it pends
    /// in the drain or a restamp carried it out to wait. Reads keep
    /// such an image blocked and lifts refuse it.
    pub(super) fn sweep_owns(&self, image: (u64, u64)) -> bool {
        self.sweep_pending.contains_key(&image) || self.sweep_carried.contains_key(&image)
    }

    /// Test-only coherence of the expiry index: exactly one row per
    /// stamped taint, at its stamp plus the TTL, plus rows of lifted
    /// images not yet popped (their stamps stay until a re-taint
    /// moves them); every carried image is still tainted and never
    /// also pending.
    #[cfg(test)]
    pub(crate) fn check_taint_expiry_index(&self) {
        for (image, stamp) in &self.taint_passes {
            let row = (stamp.saturating_add(TAINT_TTL_PASSES), *image);
            let rows = self
                .taint_expiry
                .iter()
                .filter(|(_, indexed)| indexed == image)
                .count();
            assert!(
                rows <= 1 && (rows == 0 || self.taint_expiry.contains(&row)),
                "image {image:?}: at most one expiry row, at its stamp"
            );
            if self.tainted_images.contains(image) && !self.sweep_pending.contains_key(image) {
                assert!(
                    rows == 1 || stamp.saturating_add(TAINT_TTL_PASSES) <= self.fallback_pass,
                    "image {image:?}: a live quarantine keeps its row"
                );
            }
        }
        for (_, image) in &self.taint_expiry {
            assert!(
                self.taint_passes.contains_key(image),
                "row {image:?} has a stamp"
            );
        }
        for image in self.sweep_carried.keys() {
            assert!(
                self.tainted_images.contains(image),
                "carried {image:?} is tainted"
            );
            assert!(
                !self.sweep_pending.contains_key(image),
                "carried {image:?} is not also pending"
            );
        }
    }

    /// Prune one slice of the claim store for every pending image
    /// (fix3 B2): each examined identity, claimant key and claim
    /// pays one unit, the cursors persist across yields, and a
    /// deque that exhausts the slice resumes from its front (drops
    /// already left; the deque ends at its first survivor, so a
    /// resume never re-examines a kept claim). One claimant key is
    /// read per step (D3): no per-identity key vector is ever
    /// materialized. Returns whether the cycle completed.
    fn sweep_prune_pending_slice(&mut self, credit: &mut Credit) -> bool {
        loop {
            let Some((identity, _)) = next_after(&self.claims, self.sweep_claims_after) else {
                self.sweep_claims_after = None;
                self.sweep_claim_key_after = None;
                return true;
            };
            // One key at a time past the key cursor (D3): a resumed
            // identity continues after its last completed key; a
            // stale cursor (its key vacated) still orders past it.
            let after_key = self.sweep_claim_key_after;
            let key = self
                .claims
                .get(&identity)
                .and_then(|claimants| match after_key {
                    None => claimants.keys().next().copied(),
                    Some(after) => claimants
                        .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                        .next()
                        .map(|(key, _)| *key),
                });
            let Some(key) = key else {
                // No more keys under this identity: advance past it.
                self.sweep_claims_after = Some(identity);
                self.sweep_claim_key_after = None;
                continue;
            };
            // The identity unit rides with its first examined
            // key: a resume that already completed a key skips it,
            // while a yield before any key completes re-pays on
            // re-entry (a re-examination, like a first visit).
            if after_key.is_none() {
                let Some(_unit) = credit.pay() else {
                    return false;
                };
            }
            let Some(_unit) = credit.pay() else {
                return false;
            };
            let Some(quarantined_at) = self
                .sweep_pending
                .get(&identity.image)
                .map(|pending| pending.quarantined_at)
            else {
                // Another image's claims: examined, kept.
                self.sweep_claim_key_after = Some(key);
                continue;
            };
            let mut dropped = 0usize;
            let exhausted =
                self.sweep_prune_deque(credit, &identity, &key, quarantined_at, &mut dropped);
            // Apply this deque's drops before any yield: counts
            // never lag the store.
            for _ in 0..dropped {
                self.claim_counts -= 1;
                self.unindex_claim(key);
            }
            if let Some(pending) = self.sweep_pending.get_mut(&identity.image) {
                pending.pruned += dropped;
            }
            if exhausted {
                return false;
            }
            self.sweep_claim_key_after = Some(key);
            // Vacated deques/identities leave the store (the
            // retain's emptiness rules, one step at a time). A
            // vacated identity advances the cursors at once: the
            // next step must not read a stale key cursor under the
            // following identity.
            let vacated_key = self
                .claims
                .get(&identity)
                .and_then(|claimants| claimants.get(&key))
                .is_some_and(VecDeque::is_empty);
            if vacated_key && let Some(claimants) = self.claims.edit().get_mut(&identity) {
                claimants.remove(&key);
            }
            if self.claims.get(&identity).is_some_and(BTreeMap::is_empty) {
                self.claims.edit().remove(&identity);
                self.sweep_claims_after = Some(identity);
                self.sweep_claim_key_after = None;
            }
        }
    }

    /// Examine one claimant deque front-to-back (fix3 B2): each
    /// claim pays one unit; tainted-era claims (filed before the
    /// quarantine stamp's TTL elapsed) pop into `dropped`. Claims
    /// file in pass order (the one production filing appends at the
    /// current pass, and the pass never decreases), so the first
    /// survivor ends the deque: every later claim is at least as
    /// fresh. It stays at the front, and the deque completes. The
    /// caller applies the drops. Returns whether the slice exhausted
    /// mid-deque (the unexamined claim returns to the front: only
    /// drops left before it, so the next slice examines it first).
    fn sweep_prune_deque(
        &mut self,
        credit: &mut Credit,
        identity: &CallIdentity,
        key: &JournalDomainKey,
        quarantined_at: u64,
        dropped: &mut usize,
    ) -> bool {
        loop {
            let Some(mine) = self
                .claims
                .edit()
                .get_mut(identity)
                .and_then(|claimants| claimants.get_mut(key))
            else {
                return false;
            };
            let Some(claim) = mine.pop_front() else {
                return false;
            };
            let Some(_unit) = credit.pay() else {
                mine.push_front(claim);
                return true;
            };
            if claim_survives_expiry(&claim, quarantined_at) {
                #[cfg(test)]
                assert!(
                    mine.iter()
                        .all(|later| claim_survives_expiry(later, quarantined_at)),
                    "claims file in pass order: every claim behind a survivor survives"
                );
                mine.push_front(claim);
                return false;
            }
            *dropped += 1;
        }
    }

    /// Purge one slice of one finalizing image's derived absences
    /// (fix3 B2): each entry pays one unit; neutral absences stay,
    /// state-changing ones remove. Absences inserted mid-drain
    /// describe fresh drops, so missing them is correct (they
    /// promote, never ride the lift). Returns whether the image's
    /// range completed.
    fn sweep_purge_pending_slice(&mut self, credit: &mut Credit, image: (u64, u64)) -> bool {
        loop {
            // A fresh range starts INCLUDED at the minimum native:
            // the default-floor form would exclude a native key of
            // exactly (0, 0) unpaid (caught by the exact-unit twin).
            let next = match self.sweep_purge_after {
                None => self
                    .derived_absent
                    .range((
                        std::ops::Bound::Included((image, (0u64, 0u64))),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .map(|(key, _)| *key),
                Some((_, floor)) => self
                    .derived_absent
                    .range((
                        std::ops::Bound::Excluded((image, floor)),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .map(|(key, _)| *key),
            };
            let Some((entry_image, native)) = next else {
                return true;
            };
            if entry_image != image {
                return true;
            }
            let Some(_unit) = credit.pay() else {
                return false;
            };
            let removes = self
                .derived_absent
                .get(&(image, native))
                .is_some_and(|function| !disposes_unclaimable_original(*function));
            if removes {
                self.derived_absent.remove(&(image, native));
            }
            self.sweep_purge_after = Some((image, native));
        }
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
            self.note_image_taint_at(image, Some(evidence), None);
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
