//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl KeyUseReducer {
    /// Apply one seal's (or failure's) retirement effects to the
    /// open associations (H9 §66): object retirements by exact key,
    /// session ends by model attribution. Runs BEFORE any replay or
    /// disposal the same seal/failure triggers, so a terminal can
    /// never complete a binding its own seal just unproved.
    #[cfg(test)]
    pub(crate) fn apply_invalidations(&mut self, effects: &ObjectEffects, model: &ObjectSemantics) {
        for effect in &effects.effects {
            self.apply_invalidation(effect, model);
        }
    }

    /// Shared core for a budgeted original span and the legacy whole-result
    /// adapter. No model lookup can replace a frozen metadata-at-use receipt.
    pub(super) fn apply_invalidation(&mut self, effect: &ObjectEffect, model: &ObjectSemantics) {
        match effect {
            ObjectEffect::Destroyed { object, .. }
            | ObjectEffect::Retired { object, .. }
            | ObjectEffect::AccessEnded { object, .. } => {
                // Parked evidence expires with its view (every end
                // path ends the view exactly once; nothing makes it
                // live again).
                self.parked.remove(&object.as_u64());
                self.retire_object(*object);
            }
            ObjectEffect::Downgraded { object, .. }
            | ObjectEffect::MetadataInvalidated { object, .. }
            | ObjectEffect::MetadataConflict { object, .. } => self.retire_object(*object),
            ObjectEffect::SessionEnded { session, .. } => self.retire_session(*session, model),
            _ => {}
        }
    }

    /// End every active association on one object before its S1
    /// terminal (H9 §66): each loses its join once, closing active
    /// to `key_join_lost` immediately; the terminal still lands
    /// later through the ordinary path (routing once to the
    /// unknown-key summary, never double-closing).
    pub(crate) fn retire_object(&mut self, object: ObjectId) {
        let mut lost = Vec::new();
        for open in self.open.values_mut() {
            for assoc in &mut open.associations {
                if assoc.key == object && !assoc.lost {
                    assoc.lost = true;
                    lost.push(assoc.bucket);
                }
            }
        }
        self.close_lost_buckets(&lost);
    }

    /// End every active association whose key the model attributes
    /// to one ended session (domain/session loss, H9 §66). Closes
    /// like [`Self::retire_object`].
    pub(crate) fn retire_session(&mut self, session: SessionIncarnation, model: &ObjectSemantics) {
        let mut lost = Vec::new();
        for open in self.open.values_mut() {
            for assoc in &mut open.associations {
                if assoc.lost {
                    continue;
                }
                let ended = model
                    .receipt_snapshot(assoc.key)
                    .is_some_and(|snapshot| snapshot.session == session);
                if ended {
                    assoc.lost = true;
                    lost.push(assoc.bucket);
                }
            }
        }
        self.close_lost_buckets(&lost);
    }

    /// Close newly-lost associations' proved buckets at invalidation
    /// time: active out, `key_join_lost` in. Unknown-bucket
    /// associations keep their live S1 active until the terminal
    /// (which routes the outcome); the evidence counts every join
    /// lost, proved or not.
    pub(super) fn close_lost_buckets(&mut self, lost: &[AssocBucket]) {
        for bucket in lost {
            self.evidence.join_lost = self.evidence.join_lost.saturating_add(1);
            if let AssocBucket::Proved(key) = bucket {
                let counters = self
                    .aggregates
                    .get_mut(key)
                    .expect("lost joins close reserved buckets");
                counters.active = counters.active.saturating_sub(1);
                counters.key_join_lost = counters.key_join_lost.saturating_add(1);
            }
        }
    }

    /// Assemble this quantum's positional receipts: the seal's
    /// references qualified to the settled call's ticket (never
    /// another call's), each carrying the input ordinal the qualified
    /// model join minted — never a renumbering of successful
    /// references (holes stay holes; equal handles keep both
    /// positions). Found-handle references join no input and yield no
    /// receipt. Metadata (presence, label, attribution) is the
    /// snapshot the join froze into the effect — never the model's
    /// current state, so routing delay cannot backfill an earlier
    /// use. Callers pass the seal's verified single settled call
    /// (see [`JointStaging::apply_seal`]).
    #[cfg(test)]
    pub(crate) fn receipts_for_call(
        &mut self,
        seal: &SealSuccess,
        settled: &SealedCall,
        _model: &ObjectSemantics,
        position: u64,
    ) -> Vec<KeyReceipt> {
        self.receipts_for_effects(&seal.effects.effects, settled, position)
    }

    /// Whether the settled call is same-thread nested re-entry: the
    /// model left exactly this ticket unresolved under the precise
    /// `SameThreadNested` gap. Ticket-qualified like the receipts
    /// below — never another call's gap.
    pub(crate) fn is_same_thread_nested(effects: &[ObjectEffect], settled: &SealedCall) -> bool {
        effects.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Unresolved { call, reason }
                    if *call == settled.ticket
                        && *reason == crate::semantics_objects::ObjectGap::SameThreadNested
            )
        })
    }

    /// This replay's completion evidence (keymeta §9): the settled
    /// call's length trailer outcome plus, for result-creating
    /// directs, the exact-one fresh view. Fail-closed: anything but
    /// an exact-one created view yields no fresh view, never a guess.
    pub(crate) fn completion_evidence_for_effects(
        effects: &[ObjectEffect],
        settled: &SealedCall,
    ) -> crate::keymeta::CompletionEvidence {
        let mut fresh_view = None;
        let mut created = 0u32;
        for effect in effects {
            if let ObjectEffect::Created { call, object, .. } = effect
                && *call == settled.ticket
            {
                created = created.saturating_add(1);
                fresh_view = Some(object.as_u64());
            }
        }
        crate::keymeta::CompletionEvidence {
            length: settled.length,
            fresh_view: if created == 1 { fresh_view } else { None },
        }
    }

    /// New H9 reads only its exact original End span. Ticket/input filtering
    /// preserves holes and equal-handle roles without a scan of other calls.
    pub(super) fn receipts_for_effects(
        &mut self,
        effects: &[ObjectEffect],
        settled: &SealedCall,
        position: u64,
    ) -> Vec<KeyReceipt> {
        let mut receipts = Vec::new();
        for effect in effects {
            let ObjectEffect::Referenced {
                call,
                object,
                input,
                metadata,
                label,
                key_type,
                attribution_valid,
                first_observed,
                ..
            } = effect
            else {
                continue;
            };
            if *call != settled.ticket {
                continue;
            }
            let Some(input) = input else {
                continue;
            };
            let role = self.classify_role(settled.function, *input);
            receipts.push(KeyReceipt {
                key: *object,
                function: settled.function,
                input: *input,
                role,
                position,
                metadata: *metadata,
                label: *label,
                key_type: *key_type,
                attribution_valid: *attribution_valid,
                first_observed: *first_observed,
                lost: false,
            });
        }
        receipts
    }

    /// Classify one input's role from its descriptor action, function
    /// and input ordinal. Unclassified inputs keep their receipt
    /// with [`KeyRole::Other`] plus evidence — never a guessed role,
    /// never a dropped reference.
    pub(super) fn classify_role(&mut self, function: u32, ordinal: u8) -> KeyRole {
        let name = pkcs11_module::function_name(usize::try_from(function).unwrap_or(usize::MAX));
        let action = p11scope_ebpf_common::object_policy::object_descriptor(function)
            .map(|descriptor| descriptor.action);
        match (name, action, ordinal) {
            (Some("C_WrapKey"), _, 0) => KeyRole::WrappingKey,
            (Some("C_WrapKey"), _, 1) => KeyRole::WrappedKey,
            (Some("C_DeriveKey"), _, _) => KeyRole::BaseKey,
            (Some("C_UnwrapKey"), _, _) => KeyRole::UnwrappingKey,
            (Some("C_EncapsulateKey"), _, _) => KeyRole::EncapsulationKey,
            (Some("C_DecapsulateKey"), _, _) => KeyRole::DecapsulationKey,
            (_, Some(p11scope_ebpf_common::object_policy::ObjectAction::Access), 0) => {
                KeyRole::OperationKey
            }
            _ => {
                self.evidence.unclassified_roles =
                    self.evidence.unclassified_roles.saturating_add(1);
                KeyRole::Other
            }
        }
    }
}
