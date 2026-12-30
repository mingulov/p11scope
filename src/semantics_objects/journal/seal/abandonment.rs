//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

impl JournalAdapter {
    /// Preserve staged unbounded abandonments across a void: each
    /// one refuses its incarnation permanently (model invalidation
    /// reported) before staged custody is dropped. A sole live key
    /// takes its image's abandonments; with siblings, live claimants
    /// of the abandoned call's fingerprint refuse; an abandonment no
    /// live key can account for taints its image (unknown continuing
    /// effects), as does a keyless one. Either way the void fence
    /// never becomes replacement birth authority over continuing
    /// provider effects.
    pub(in crate::semantics_objects::journal) fn preserve_abandonment_refusals(
        &mut self,
        model: &mut ObjectSemantics,
        fence: u64,
    ) -> ObjectEffects {
        self.preserve_abandonment_refusals_scoped(model, None, fence)
    }

    /// Preserve staged unbounded abandonments as permanent refusals,
    /// optionally scoped to the exact entries one wipe erases (`None`
    /// preserves every entry, for stream voids). Entries outside the
    /// wiped set keep their abandonments staged for their own seals;
    /// every erased abandonment (including unbound barrier members)
    /// refuses its incarnation or taints its image before the wipe.
    /// Atomic callers (seal and raw-disposal voids) run this to
    /// completion: each image's liveness basis builds once through
    /// the shared cursor-based builder, chunked by the leaf bound,
    /// instead of rescanning the per-image index per entry. `fence`
    /// is the void's upper: it evidences the taints this wipe decides
    /// and scopes the doom's taint skip (a fenced quarantine never
    /// excuses a doom).
    pub(in crate::semantics_objects::journal) fn preserve_abandonment_refusals_scoped(
        &mut self,
        model: &mut ObjectSemantics,
        only_wiped: Option<&BTreeSet<JournalNativeKey>>,
        fence: u64,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let mut doomed: BTreeMap<JournalDomainKey, bool> = BTreeMap::new();
        let mut taint: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut neutral_absent: Vec<((u64, u64), JournalNativeKey, u32)> = Vec::new();
        let mut unowned: Vec<((u64, u64), bool)> = Vec::new();
        let mut bases: BTreeMap<(u64, u64), PreservedBasis> = BTreeMap::new();
        for (key, entry) in self.staged.open().iter() {
            if only_wiped.is_some_and(|wiped| !wiped.contains(key)) {
                continue;
            }
            let Some(staged) = entry.abandon.as_ref() else {
                continue;
            };
            if abandon_disposition(staged.abandon.reason())
                != Some(AbandonDisposition::UnboundedInvalidation)
            {
                continue;
            }
            if self.abandonment_disposes_here(entry) {
                // Effect-free abandonments carry no continuing
                // object effects: the void fence suffices, so the
                // wipe preserves no doom and taints no image for
                // them. Their late terminals stay expected-absent
                // (the wipe filter only covers unterminated calls).
                neutral_absent.push((entry.image, *key, entry.function));
                continue;
            }
            loop {
                let mut left = SCOPED_RECOVERY_SLICE;
                let mut budget = usize::MAX;
                if self.preserve_basis_step(&mut bases, entry.image, &mut left, &mut budget) {
                    break;
                }
            }
            let basis = bases.get(&entry.image).expect("completed basis");
            let (keys, tainted) = self.preserve_decision(basis, &shape_of_entry(entry));
            // A doom grounded in any capable frame never mints past
            // it; only an exit-grounded doom does.
            let capable = !Self::abandon_proves_frame_dead(staged.abandon.reason());
            if tainted {
                unowned.push((entry.image, capable));
            }
            for key in keys {
                doomed
                    .entry(key)
                    .and_modify(|kept| *kept |= capable)
                    .or_insert(capable);
            }
        }
        for (image, key, function) in neutral_absent {
            self.note_derived_absence(image, key, function);
        }
        for (image, capable) in unowned {
            if self.unowned_abandonment_marks(image, capable) {
                taint.insert(image);
            }
        }
        for image in taint {
            // Unaccounted abandonments evidence unknown continuing
            // effects: the taint holds until the TTL quarantine
            // expires (fences never lift it; re-taint on arrival).
            self.taint_image_at(image, TaintCause::UnclaimedInvalidation, None);
        }
        for (key, capable) in doomed {
            if self.image_taint_blocks((key.cookie, key.exec), fence) {
                continue;
            }
            let (era, registered) = self
                .domains
                .key_states()
                .get(&key)
                .map(|state| (state.era, state.model_registered))
                .expect("doomed key");
            if registered {
                let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
                let refused = model.abandon_domain(domain, &mut self.ledger);
                effects.effects.extend(refused.effects);
            }
            let lived = self.key_is_live(key);
            self.domains.refuse(key, capable);
            self.claim_store.note_key_death(lived);
        }
        effects
    }

    /// Drop the calls of this program that a thread ended inside of: nothing
    /// more is heard of them, and every seal would wait for them. Nobody knows
    /// what one that may free handles did, so the key histories of the process
    /// end there and new ones may begin.
    pub(in crate::semantics_objects::journal) fn settle_calls_ended_inside(
        &mut self,
        image: (u64, u64),
        frontier: u64,
    ) {
        let gone: BTreeMap<_, _> = (self.staged.open().iter())
            .filter(|(_, entry)| {
                let identity = identity_of_begin(&entry.begin);
                entry.image == image
                    && ended_inside(entry, frontier)
                    && !self.identity_claimed(&identity)
            })
            .map(|(native, entry)| (*native, entry.function))
            .collect();
        self.remove_open_where(|native, _| gone.contains_key(native));
        if (gone.values()).any(|function| call_may_free_a_handle(*function, 0)) {
            self.end_histories_of(image.0);
        }
    }

    /// Fence one void explicitly: every key's fence rises to the voided
    /// interval's upper cut, and every model-held domain records the
    /// interval as lost. Unregistered keys fence adapter-side only —
    /// their domains hold no model history to fence, and their future
    /// births still resume at or above the fence.
    pub(in crate::semantics_objects::journal) fn fence_void(
        &mut self,
        model: &mut ObjectSemantics,
        upper: u64,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let live: Vec<(JournalDomainKey, u64, bool)> = self
            .domains
            .key_states()
            .iter()
            .map(|(key, state)| (*key, state.era, state.model_registered))
            .collect();
        for (key, era, registered) in live {
            self.domains.fence_key(key, upper).expect("fenced key");
            if !registered {
                continue;
            }
            let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
            let lost = model.outcome_lost(
                super::super::LostOutcome::Voided(
                    domain,
                    RefCut::sealed(ConsumptionOrdinal(upper)),
                ),
                &mut self.ledger,
            );
            effects.effects.extend(lost.effects);
        }
        effects
    }
}
