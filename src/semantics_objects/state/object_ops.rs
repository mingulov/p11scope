//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    pub(super) fn reference(
        &mut self,
        token: CallToken,
        id: ObjectId,
        key_use: bool,
        input: Option<u8>,
        effects: &mut ObjectEffects,
    ) {
        // The metadata snapshot freezes here, at the qualified join:
        // whatever the view learns later (even before H9 assembles
        // the receipt) cannot rewrite this observation.
        let Some(view) = self.objects.get(&id) else {
            return;
        };
        let metadata = Self::metadata_flags_of(view);
        let label = self.resolved_label(id);
        let key_type = view.frozen_key_type();
        let attribution_valid = view.attribution == super::super::Attribution::Valid;
        let first_observed = matches!(view.origin, ViewOrigin::FirstObserved);
        if let Some(view) = self.objects.get_mut(&id) {
            view.references = view.references.saturating_add(1);
            if key_use {
                view.key_uses = view.key_uses.saturating_add(1);
                view.key_retained = true;
            }
            effects.push(ObjectEffect::Referenced {
                call: token,
                object: id,
                key_use,
                input,
                metadata,
                label,
                key_type,
                attribution_valid,
                first_observed,
            });
        }
    }

    /// An invalid-handle return ends access only for the argument it
    /// names. When the argument cannot be identified, every settled input's
    /// continuity becomes uncertain instead.
    pub(super) fn end_input_access(&mut self, call: &PendingCall, effects: &mut ObjectEffects) {
        let rv = call.completion.as_ref().map(|c| CkRv(c.rv));
        let present: Vec<usize> = (0..call.inputs.len())
            .filter(|i| call.inputs[*i] != HandleInput::Absent)
            .collect();
        let named = if is_function(call.function, "C_WrapKey") {
            if rv == Some(CkRv::WRAPPING_KEY_HANDLE_INVALID) {
                Some(0)
            } else if rv == Some(CkRv::KEY_HANDLE_INVALID) {
                Some(1)
            } else {
                None
            }
        } else if is_function(call.function, "C_UnwrapKey")
            && rv == Some(CkRv::UNWRAPPING_KEY_HANDLE_INVALID)
        {
            Some(0)
        } else if present.len() == 1 {
            Some(present[0])
        } else {
            None
        };
        match named {
            Some(index) => {
                if let OriginState::Settled(id) = call.snapshot.inputs[index] {
                    self.end_view(id, Lifetime::AccessEnded(ObjectGap::InvalidHandle), effects);
                }
            }
            None => {
                for origin in call.snapshot.inputs {
                    if let OriginState::Settled(id) = origin {
                        self.end_view(id, Lifetime::Retired(ObjectGap::InvalidHandle), effects);
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // object actions
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_creation(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        family: CreationFamily,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
    ) {
        match outcome {
            Outcome::Failed | Outcome::SessionInvalid => return,
            Outcome::InvalidHandle => {
                self.end_input_access(call, effects);
                return;
            }
            Outcome::Pending => {
                self.unresolved(effects, token, ObjectGap::PendingResultUnavailable);
                return;
            }
            Outcome::Ambiguous => {
                self.unresolved(effects, token, ObjectGap::AmbiguousOutcome);
                return;
            }
            Outcome::Ok | Outcome::Partial => {}
        }
        let Some(session) = session else {
            self.unresolved(effects, token, ObjectGap::UnprovenSession);
            return;
        };
        let completion = call.completion.as_ref().expect("completion");
        if let Some(reason) = interference {
            self.unresolved(effects, token, reason);
            if let Some(outputs) = call.known_outputs() {
                for handle in outputs {
                    self.tombstone(call.domain, session, handle, effects);
                }
            }
            return;
        }
        // Encapsulation query shapes (null or unavailable entry
        // ciphertext-pointer decision) supply no output authority
        // and count no key use: a length probe performs no
        // cryptographic operation. The sentinel cell is untouched
        // garbage and must not tombstone anything.
        if matches!(family, CreationFamily::Encapsulate)
            && call.entry_output != OutputEvidence::NonNull
        {
            self.unresolved(effects, token, ObjectGap::ResultProtocolUnavailable);
            return;
        }
        // Inputs: copy source is a reference; derive base/unwrapping
        // key/KEM input a use.
        if call.inputs[0] != HandleInput::Absent {
            let key_use = matches!(
                family,
                CreationFamily::Derive
                    | CreationFamily::Unwrap
                    | CreationFamily::Encapsulate
                    | CreationFamily::Decapsulate
            );
            match self.join_input(call, token, 0, session, effects) {
                Ok(Some(id)) => self.reference(token, id, key_use, Some(0), effects),
                Ok(None) => {}
                Err(reason) => self.unresolved(effects, token, reason),
            }
        }
        let Some(authorized) = call.authorized_slots(completion) else {
            self.gap(ObjectGap::ResultProtocolUnavailable);
            effects.push(ObjectEffect::Gap {
                reason: ObjectGap::ResultProtocolUnavailable,
            });
            return;
        };
        let mut candidates: Vec<(u8, ObjectHandle)> = Vec::new();
        for (slot, ok) in authorized.iter().enumerate() {
            if !ok {
                continue;
            }
            match completion.results[slot] {
                ResultSlot::Handle(h) => candidates.push((slot as u8, h)),
                _ => self.gap_effect(effects, ObjectGap::OutputUnreadable),
            }
        }
        if candidates.len() == 2 && candidates[0].1 == candidates[1].1 {
            self.unresolved(effects, token, ObjectGap::PairDuplicate);
            self.tombstone(call.domain, session, candidates[0].1, effects);
            return;
        }
        // Conservative KEM collision rule: an output handle equal to
        // this call's input handle creates no output object and never
        // merges identities (generic HandleReuse would otherwise
        // retire the live input and mint over it). The input use
        // above stands; only output creation is refused, without
        // tombstoning the live input binding.
        if matches!(
            family,
            CreationFamily::Encapsulate | CreationFamily::Decapsulate
        ) && matches!(call.inputs[0], HandleInput::Value(input) if candidates.iter().any(|(_, h)| *h == input))
        {
            self.unresolved(effects, token, ObjectGap::OutputCollision);
            return;
        }
        let mut created: [Option<ObjectId>; 2] = [None, None];
        for (slot, handle) in candidates {
            if let Some(Binding::View(old)) = self.domains[&call.domain]
                .bindings
                .get(&(session, handle))
                .copied()
            {
                self.end_view(old, Lifetime::Retired(ObjectGap::HandleReuse), effects);
            }
            let template = if family == CreationFamily::GeneratePair {
                slot as usize
            } else {
                0
            };
            let requested = requested_fields(call.requested[template].as_ref());
            let birth = Birth::Observed {
                start_ns: call.entry_ns,
                end_ns: completion.end_ns,
            };
            match self.alloc_view(
                call.domain,
                session,
                handle,
                ViewOrigin::Created(family),
                birth,
                requested,
                Lifetime::Live,
            ) {
                Ok(id) => {
                    created[slot as usize] = Some(id);
                    effects.push(ObjectEffect::Created {
                        call: token,
                        slot,
                        object: id,
                        session,
                    });
                    // R2 new-site (allowlist-v3 R2 amendment): a
                    // successful creation return promotes the fresh
                    // view's finite requested facts to established,
                    // except `CKA_TOKEN` (token persistence stays
                    // query-established). Success means the provider
                    // honored the exact finite template or failed the
                    // call; unknown/conflict shapes never promote.
                    // No MetadataEstablished effect: the Created
                    // effect marks the call, and queries stay
                    // NotQueried (no attribute was read back). Later
                    // queries conflict/invalidate through `establish`.
                    // Promoted facts record source `creation_success`
                    // per field (keymeta §6/K5). Controller
                    // KEYMETA-T1 rulings 2026-11-16, ruling 2: a
                    // template beyond eight slots still promotes its
                    // observed cells; the truncation itself is
                    // recorded on the view so unseen fields carry
                    // the named reason instead of being inferred.
                    if let Some(view) = self.objects.get_mut(&id) {
                        view.creation_truncated = call.requested[template]
                            .as_ref()
                            .is_some_and(AttributeList::truncated);
                        view.creation_seen = requested_seen(call.requested[template].as_ref());
                        // Fix round 4: the curve reason needs a fully
                        // read template, and never the private half of
                        // a keypair (slot 1 carries the private
                        // template; `CKA_EC_PARAMS` lives in the
                        // public one). A partly-read template is not
                        // seen: its unseen fields name the
                        // partly-read reason instead.
                        let partly_read = call.requested[template]
                            .as_ref()
                            .is_some_and(AttributeList::partly_read);
                        view.creation_partly_read = partly_read;
                        view.creation_template_seen =
                            call.requested[template].is_some() && !partly_read;
                        if family == CreationFamily::GeneratePair && slot == 1 {
                            view.keypair_private = true;
                        }
                        // Fix round 5 (controller KEYMETA-T1 fix4
                        // ruling 2026-11-16): only a `C_CreateObject`
                        // template and the public half (slot 0) of a
                        // `C_GenerateKeyPair` are expected to carry
                        // `CKA_EC_PARAMS` for Edwards/Montgomery keys
                        // — unwrap templates for those private keys
                        // must not carry it, and copy templates can
                        // only change modifiable attributes. The
                        // unestablished-curve reason needs this birth
                        // fact; the mismatch reason never does (it
                        // names observed facts).
                        view.creation_expects_curve_params = family == CreationFamily::Create
                            || (family == CreationFamily::GeneratePair && slot == 0);
                        for kind in [
                            SafeAttributeKind::Class,
                            SafeAttributeKind::KeyType,
                            SafeAttributeKind::ValueLen,
                            SafeAttributeKind::ModulusBits,
                            SafeAttributeKind::EcParams,
                            SafeAttributeKind::ParameterSet,
                        ] {
                            let index = field_index(kind);
                            if let FieldState::Value(value) = view.requested[index] {
                                view.established[index] = FieldState::Value(value);
                                view.established_source[index] = Some(FieldSource::CreationSuccess);
                            }
                        }
                    }
                }
                Err(reason) => {
                    self.set_binding(call.domain, session, handle, None);
                    self.unresolved(effects, token, reason);
                }
            }
        }
        // Both handles of one successful `C_GenerateKeyPair` return
        // minted views: each is the other's pair mate, so the
        // private key can inherit the public key's established size.
        // Anything else (a refused allocation, a duplicate pair, a
        // single-handle family) leaves no mate, hence no inheritance.
        if family == CreationFamily::GeneratePair
            && let [Some(first), Some(second)] = created
        {
            if let Some(view) = self.objects.get_mut(&first) {
                view.pair_mate = Some(second);
            }
            if let Some(view) = self.objects.get_mut(&second) {
                view.pair_mate = Some(first);
            }
        }
    }

    pub(super) fn apply_destroy(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
    ) {
        let Some(session) = session else {
            if outcome.may_affect() {
                // Unknown session: every compatible view may be affected.
                self.retire_aliases(
                    call.domain,
                    None,
                    SlotScope::Unknown,
                    None,
                    ObjectGap::DestroyAlias,
                    effects,
                );
            }
            return;
        };
        let target = call.snapshot.inputs[0];
        let handle = match call.inputs[0] {
            HandleInput::Value(h) => Some(h),
            _ => None,
        };
        let scope = self.session_scope(Some(session));
        let current_target = match target {
            OriginState::Settled(id)
                if handle.is_some_and(|h| {
                    self.domains[&call.domain].bindings.get(&(session, h))
                        == Some(&Binding::View(id))
                }) =>
            {
                Some(id)
            }
            _ => None,
        };
        match outcome {
            Outcome::Failed | Outcome::SessionInvalid => {}
            Outcome::InvalidHandle => {
                if let Some(id) = current_target {
                    self.end_view(id, Lifetime::AccessEnded(ObjectGap::InvalidHandle), effects);
                } else if let Some(h) = handle
                    && self.domains[&call.domain].bindings.get(&(session, h))
                        == Some(&Binding::Tombstone)
                {
                    self.set_binding(call.domain, session, h, None);
                }
            }
            Outcome::Pending | Outcome::Ambiguous => {
                if let Some(id) = current_target {
                    self.end_view(id, Lifetime::Retired(ObjectGap::AmbiguousOutcome), effects);
                }
                self.retire_aliases(
                    call.domain,
                    Some(session),
                    scope,
                    None,
                    ObjectGap::DestroyAlias,
                    effects,
                );
                self.unresolved(effects, token, ObjectGap::AmbiguousOutcome);
            }
            Outcome::Ok | Outcome::Partial => {
                if let Some(reason) = interference {
                    if let Some(id) = current_target {
                        self.end_view(id, Lifetime::Retired(reason), effects);
                    }
                    self.retire_aliases(
                        call.domain,
                        Some(session),
                        scope,
                        None,
                        ObjectGap::DestroyAlias,
                        effects,
                    );
                    self.unresolved(effects, token, reason);
                    return;
                }
                let mut target_id = current_target;
                if let Some(id) = current_target {
                    self.destroy_view(token, id, effects);
                } else if let Some(h) = handle {
                    match (
                        target,
                        self.domains[&call.domain]
                            .bindings
                            .get(&(session, h))
                            .copied(),
                    ) {
                        (OriginState::Deferred, None) => {
                            // First observed at its destruction; birth unknown.
                            match self.alloc_view(
                                call.domain,
                                session,
                                h,
                                ViewOrigin::FirstObserved,
                                Birth::Unknown,
                                [FieldState::Unknown; METADATA_FIELDS],
                                Lifetime::Destroyed,
                            ) {
                                Ok(id) => {
                                    effects.push(ObjectEffect::FirstObserved {
                                        call: token,
                                        object: id,
                                        session,
                                    });
                                    effects.push(ObjectEffect::Destroyed {
                                        call: token,
                                        object: id,
                                    });
                                    target_id = Some(id);
                                }
                                Err(reason) => self.unresolved(effects, token, reason),
                            }
                        }
                        (_, Some(Binding::Tombstone)) => {
                            self.set_binding(call.domain, session, h, None);
                            self.unresolved(effects, token, ObjectGap::DependencyBroken);
                        }
                        (_, current) => {
                            if let Some(Binding::View(id)) = current {
                                self.end_view(
                                    id,
                                    Lifetime::Retired(ObjectGap::StaleOrigin),
                                    effects,
                                );
                            }
                            self.unresolved(effects, token, ObjectGap::StaleOrigin);
                        }
                    }
                } else {
                    self.unresolved(effects, token, ObjectGap::UnprovenInput);
                }
                self.retire_aliases(
                    call.domain,
                    Some(session),
                    scope,
                    target_id,
                    ObjectGap::DestroyAlias,
                    effects,
                );
            }
        }
    }

    /// Retire views in other sessions of the exact domain whose scope is
    /// compatible, unless both they and the proven target are distinct
    /// continuous creations.
    pub(super) fn retire_aliases(
        &mut self,
        domain: ObjectDomain,
        session: Option<SessionIncarnation>,
        scope: SlotScope,
        target: Option<ObjectId>,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        let target_created = target
            .and_then(|t| self.objects.get(&t))
            .is_some_and(ViewRecord::created);
        for id in self.live_views(domain) {
            let view = &self.objects[&id];
            if Some(view.session) == session {
                continue;
            }
            if !self.session_scope(Some(view.session)).compatible(scope) {
                continue;
            }
            if target_created && view.created() && Some(id) != target {
                continue;
            }
            self.end_view(id, Lifetime::Retired(reason), effects);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_access(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        metadata_interference: Option<bool>,
        effects: &mut ObjectEffects,
    ) {
        match outcome {
            Outcome::Failed | Outcome::SessionInvalid => return,
            Outcome::InvalidHandle => {
                self.end_input_access(call, effects);
                return;
            }
            Outcome::Pending => {
                self.unresolved(effects, token, ObjectGap::PendingResultUnavailable);
                return;
            }
            Outcome::Ambiguous => {
                self.unresolved(effects, token, ObjectGap::AmbiguousOutcome);
                return;
            }
            Outcome::Ok | Outcome::Partial => {}
        }
        let Some(session) = session else {
            self.unresolved(effects, token, ObjectGap::UnprovenSession);
            return;
        };
        if let Some(reason) = interference {
            self.unresolved(effects, token, reason);
            return;
        }
        let key_use = matches!(
            call.action(),
            Some(ObjectAction::Access | ObjectAction::OperationImport)
        ) && !is_function(call.function, "C_GetObjectSize");
        for index in 0..call.inputs.len() {
            match self.join_input(call, token, index, session, effects) {
                Ok(Some(id)) => {
                    let input = u8::try_from(index).ok();
                    self.reference(token, id, key_use, input, effects);
                    if let Some(metadata_uncertain) = metadata_interference {
                        if metadata_uncertain {
                            self.unresolved(effects, token, ObjectGap::MetadataUncertain);
                        } else if let Some(list) =
                            call.completion.as_ref().and_then(|c| c.attributes)
                        {
                            self.establish(token, id, &list, effects);
                        }
                    }
                }
                Ok(None) => {}
                Err(reason) => self.unresolved(effects, token, reason),
            }
        }
    }

    pub(super) fn establish(
        &mut self,
        token: CallToken,
        id: ObjectId,
        list: &AttributeList,
        effects: &mut ObjectEffects,
    ) {
        let Some(view) = self.objects.get_mut(&id) else {
            return;
        };
        let mut established = false;
        for observation in list.observations() {
            let Some(kind) = observation.kind else {
                continue;
            };
            let index = field_index(kind);
            view.queries[index] = observation.status;
            let Some(value) = observation.value else {
                continue;
            };
            view.established[index] = match view.established[index] {
                FieldState::Unknown | FieldState::Invalidated(_) => {
                    established = true;
                    // Keymeta §6/K5: a query read proves this field.
                    view.established_source[index] = Some(FieldSource::Query);
                    FieldState::Value(value)
                }
                // A confirming query keeps the first establisher: a
                // promoted fact never changes source silently.
                FieldState::Value(old) if old == value => FieldState::Value(old),
                // Conflict, never last-writer-wins: the earlier value stays
                // as history. The contradicted value's provenance clears
                // with it (fail-closed: no stale `Some` behind the
                // render mask for the next consumer to trust).
                FieldState::Value(old) => {
                    effects.push(ObjectEffect::MetadataConflict {
                        call: token,
                        object: id,
                        field: kind,
                    });
                    view.established_source[index] = None;
                    FieldState::Conflict(Some(old))
                }
                FieldState::Conflict(earlier) => {
                    effects.push(ObjectEffect::MetadataConflict {
                        call: token,
                        object: id,
                        field: kind,
                    });
                    view.established_source[index] = None;
                    FieldState::Conflict(earlier)
                }
            };
        }
        if established {
            effects.push(ObjectEffect::MetadataEstablished {
                call: token,
                object: id,
            });
        }
    }

    pub(super) fn invalidate_metadata(
        &mut self,
        id: ObjectId,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        let Some(view) = self.objects.get_mut(&id) else {
            return;
        };
        let mut changed = false;
        for (index, field) in view.established.iter_mut().enumerate() {
            *field = match *field {
                FieldState::Value(v) => {
                    changed = true;
                    FieldState::Invalidated(Some(v))
                }
                FieldState::Conflict(earlier) => {
                    changed = true;
                    FieldState::Invalidated(earlier)
                }
                other => other,
            };
            // An invalidated slot keeps no provenance: the old proof
            // no longer establishes anything (fail-closed with the
            // conflict arms above).
            if !matches!(*field, FieldState::Value(_)) {
                view.established_source[index] = None;
            }
        }
        // Seal bound (journal `SealEffectBound`): only an established or
        // conflicting field invalidates. Each invalidation needs an
        // arming: `establish` re-arms at most one view per input
        // handle, and R2 promotion arms each minted view, at most
        // one per result handle — the bound counts both terms.
        if changed {
            effects.push(ObjectEffect::MetadataInvalidated { object: id, reason });
        }
    }

    pub(super) fn apply_set_attributes(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
    ) {
        if !outcome.may_affect() {
            if outcome == Outcome::InvalidHandle {
                self.end_input_access(call, effects);
            }
            return;
        }
        let Some(session) = session else {
            self.widen_unknown_session(call, SlotScope::Unknown, effects);
            return;
        };
        let target = match call.snapshot.inputs[0] {
            OriginState::Settled(id) => Some(id),
            _ => None,
        };
        if let Some(id) = target {
            self.invalidate_metadata(id, ObjectGap::MetadataUncertain, effects);
        }
        // A mutation through this view may reach possibly aliasing views.
        let scope = self.session_scope(Some(session));
        let target_created = target
            .and_then(|t| self.objects.get(&t))
            .is_some_and(ViewRecord::created);
        for id in self.live_views(call.domain) {
            let view = &self.objects[&id];
            if view.session == session || !self.session_scope(Some(view.session)).compatible(scope)
            {
                continue;
            }
            if target_created && view.created() {
                continue;
            }
            self.invalidate_metadata(id, ObjectGap::MetadataUncertain, effects);
        }
        if outcome == Outcome::Ok && interference.is_none() {
            if let Ok(Some(id)) = self.join_input(call, token, 0, session, effects) {
                self.reference(token, id, false, Some(0), effects);
            }
        } else if let Some(reason) = interference {
            self.unresolved(effects, token, reason);
        }
    }

    pub(super) fn apply_find(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        session: Option<SessionIncarnation>,
        interference: Option<ObjectGap>,
        effects: &mut ObjectEffects,
    ) {
        if !outcome.success_like() {
            return;
        }
        let Some(session) = session else {
            return;
        };
        if let Some(reason) = interference {
            self.unresolved(effects, token, reason);
            return;
        }
        let (handles, truncated) = match call.completion.as_ref().expect("completion").found {
            FindResult::Handles { handles, truncated } => (handles, truncated),
            // An unreadable find attempted its output and lost it, so
            // it names the gap like a truncated result does; a find
            // whose output was never captured stays silent.
            FindResult::Unreadable => {
                self.gap_effect(effects, ObjectGap::OutputUnreadable);
                return;
            }
            FindResult::NotCaptured => return,
        };
        if truncated {
            self.gap_effect(effects, ObjectGap::OutputUnreadable);
        }
        let mut seen: Vec<ObjectHandle> = Vec::new();
        for handle in handles.into_iter().flatten() {
            if seen.contains(&handle) {
                self.unresolved(effects, token, ObjectGap::OutputCollision);
                continue;
            }
            seen.push(handle);
            match self.domains[&call.domain]
                .bindings
                .get(&(session, handle))
                .copied()
            {
                Some(Binding::View(id)) => self.reference(token, id, false, None, effects),
                Some(Binding::Tombstone) => {
                    self.unresolved(effects, token, ObjectGap::DependencyBroken)
                }
                None => match self.alloc_view(
                    call.domain,
                    session,
                    handle,
                    ViewOrigin::FirstObserved,
                    Birth::Unknown,
                    [FieldState::Unknown; METADATA_FIELDS],
                    Lifetime::Live,
                ) {
                    Ok(id) => {
                        effects.push(ObjectEffect::FirstObserved {
                            call: token,
                            object: id,
                            session,
                        });
                        self.reference(token, id, false, None, effects);
                    }
                    Err(reason) => self.unresolved(effects, token, reason),
                },
            }
        }
    }
}
