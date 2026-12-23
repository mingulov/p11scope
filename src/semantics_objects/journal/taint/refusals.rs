//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/taint.rs

use super::*;

impl JournalAdapter {
    /// Test-only synchronous raw refusal: the production refusal plus
    /// its deferred rejection run to completion and filled in.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn refuse_disposed_raw(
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
    pub(in crate::semantics_objects::journal) fn refuse_disposed_raw_deferred(
        &mut self,
        model: &mut ObjectSemantics,
        images: impl Iterator<Item = (u64, u64)>,
        unlocalized: bool,
        gap: JournalGap,
    ) -> SealFailure {
        if unlocalized {
            self.stream.invalidated = true;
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
                self.rejections.raw_rejection = Some(ticket);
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
            self.rejections.raw_rejection = Some(ticket);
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
    pub(in crate::semantics_objects::journal) fn refuse_pregrant_disposed_raw(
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
            self.rejections.raw_rejection = Some(ticket);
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
            .session
            .resource_producers
            .as_ref()
            .map_or(0, |producers| producers.native_domain().journal_tag());
        let mut entry = self
            .staged
            .open
            .get_mut(&native)
            .expect("retained original");
        let key = JournalDomainKey {
            domain_tag: tag,
            caller: 0,
            cookie: entry.image.0,
            exec: entry.image.1,
            router: 0,
            incarnation: 0,
        };
        entry.s1only_subject = Some(key);
        self.staged.s1only_open.insert(native);
        assert!(
            !self.domains.keys.contains_key(&key),
            "the subject key is unminted"
        );
        key.image()
    }

    /// Test-only: the image taint's recorded evidence (None: no taint
    /// entry; Some(None): permanent).
    #[cfg(test)]
    pub(crate) fn taint_evidence_for_test(&self, image: (u64, u64)) -> Option<Option<u64>> {
        self.taint.taint_evidence.get(&image).copied()
    }

    pub(crate) fn taint_lifts_at_fence_for_test(&self, image: (u64, u64)) -> bool {
        !self.image_taint_blocks(image, *self.stream.voided_through)
    }
}
