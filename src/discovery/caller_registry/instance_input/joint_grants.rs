//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
use crate::semantics_key_use::JOINT_BIRTH_AFTER_CALLS;

impl CallerRegistry {
    /// A module LABEL from this original's frozen physical context. This
    /// grants no provider authority: the lane must validate the SAME Current
    /// and the ordinary promotion consumer must accept its owner/scope proof.
    /// A later mapping, an ambiguous alias or a superseded physical context
    /// cannot label an earlier New.
    pub(crate) fn joint_current_provider_module<'a>(
        &'a self,
        current: &crate::semantic_capture::CurrentPartitionReceipt,
        binding: &SemanticCallerBinding,
        subset: &AttestedSubset,
    ) -> Option<&'a ModuleKey> {
        let phase = self.publication.joint()?;
        let end = phase.physical_prefix_end?;
        if current.birth_quantum() != Some(phase.identity)
            || phase.base_revision != self.publication.facts_revision()
            || phase.frontier.is_some()
            || phase.applied.is_some()
            || phase.targets_bound
            || end > self.intake.staged().len()
            || current.domain() != binding.domain()
            || current.image() != binding.image()
            || !std::sync::Arc::ptr_eq(current.original_pin(), &binding.pin())
            || !binding.scope_current()
            || !self.records.holds_caller(binding.caller())
            || self.retired.contains(binding.caller())
        {
            return None;
        }
        let object = current.endpoint().object;
        let names_object = |key: &ModuleKey| module_key_names_object(subset.pins(), object, key);
        let mut selected: Option<&ModuleKey> = None;
        // Positive catalog rows remain subject to ALL original prefix
        // negatives below; no first-positive/first-alias selection.
        // The caller-range walk below can return early, so count its
        // upper bound up front (like the staged-prefix bump below).
        #[cfg(test)]
        self.note_registry_visits(self.edges_of(binding.caller()).count());
        for edge in self.edges_of(binding.caller()) {
            let module = self.records.module(edge.module)?;
            if edge.mapping != MappingState::Mapped || !names_object(&module.key) {
                continue;
            }
            if edge.double_loaded
                || module.lifecycle == super::ModuleLifecycle::Unloaded
                || !subset.proves_provider_module(object, &module.key)
                || selected.is_some_and(|old| old != &module.key)
            {
                return None;
            }
            selected = Some(&module.key);
        }
        #[cfg(test)]
        self.note_registry_visits(end);
        for row in &self.intake.staged()[..end] {
            match row {
                Mutation::NoteMapping { admitted, info, .. }
                    if admitted.caller() == binding.caller() =>
                {
                    if !names_object(&info.key) {
                        // Unidentified rows cannot disambiguate a retained
                        // physical provider; unrelated physical files can.
                        if matches!(info.key, ModuleKey::Unidentified { .. }) {
                            return None;
                        }
                        continue;
                    }
                    if admitted.pid() != current.original_pin().pid()
                        || info.double_loaded
                        || !subset.proves_provider_module(object, &info.key)
                        || selected.is_some_and(|old| old != &info.key)
                    {
                        return None;
                    }
                    selected = Some(&info.key);
                }
                Mutation::RetireCaller { caller, .. }
                | Mutation::NoteMemberUnscanned { caller }
                    if *caller == binding.caller() =>
                {
                    return None;
                }
                Mutation::NoteModuleAbsent { absent, .. }
                    if absent.caller() == binding.caller()
                        && self
                            .records
                            .module(absent.module())
                            .is_none_or(|module| names_object(&module.key)) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        selected
    }
}

/// The map and its allocation probe use this exact value, including the
/// lease which owns the copied key's text. Removing a row refunds that key;
/// the separately retained bucket allocation remains charged.
pub(crate) struct PendingJointGrant {
    pub(super) receipt: crate::semantics_objects::journal::BootstrapReceipt,
    pub(super) origin: Option<CollectedCallOrigin>,
    pub(super) registration: Option<usize>,
    pub(super) application: Option<JointGrantApplication>,
    /// Validate epoch that wrote `application`: only the current
    /// epoch's marks count (stale marks read as absent, so no
    /// clear-all walk is needed per publish).
    pub(super) application_epoch: u64,
    pub(super) _key_storage: ResourceLease,
}
/// Exact original associations re-read from the actual staged publication.
pub(super) struct JointGrantApplication {
    pub(super) registration: usize,
    pub(super) caller: CallerId,
    pub(super) original: Option<CollectedCallOrigin>,
}

/// Only the actual registration staging boundary constructs this window.
/// It is ordering metadata, never admission or birth authority.
pub(crate) struct JointRegistrationStart(pub(super) usize);
pub(crate) struct JointRegistrationWindow {
    pub(super) start: usize,
    pub(super) end: usize,
}

pub(super) struct JointRegistrationSlot {
    pub(super) hash: u64,
    pub(super) row: usize,
    pub(super) registration: Option<usize>,
    pub(super) first_call: Option<usize>,
    pub(super) fits: bool,
    pub(super) mintable: bool,
}

/// One paid temporary index of the registry's ORIGINAL staging rows. The
/// exclusive borrow keeps that allocation alive across lexical reservations;
/// no key text, calls or registration facts are copied into this index.
pub(crate) struct JointRegistrationPlan<'a> {
    pub(super) rows: Vec<JointRegistrationSlot>,
    pub(super) registry: &'a mut CallerRegistry,
    pub(super) staged_len: usize,
    pub(super) records: usize,
    pub(super) limit: usize,
    pub(super) _storage: ResourceLease,
}

impl JointRegistrationPlan<'_> {
    /// Validated staging position plus its fits bit: subject, window,
    /// key, caller and original guards only. Read-only; the duplicate
    /// verdict and the fits gate below decide on this position.
    pub(super) fn validated_position(
        &self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<(usize, bool), JointReceiptInstallRefusal> {
        if self.staged_len != self.registry.intake.staged().len()
            || self.records != self.registry.instance_state.records.len()
            || self.limit != self.registry.instance_state.limit
            || window.start > window.end
            || window.end > self.staged_len
        {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        let hash = self
            .registry
            .grants
            .joint_grants
            .hasher()
            .hash_one(&input.key);
        let at = self
            .rows
            .binary_search_by_key(&hash, |row| row.hash)
            .map_err(|_| JointReceiptInstallRefusal::SubjectMismatch)?;
        let row = &self.rows[at];
        let position = row
            .registration
            .filter(|at| *at >= window.start && *at < window.end)
            .ok_or(JointReceiptInstallRefusal::SubjectMismatch)?;
        let Some(Mutation::NoteInstance(registration)) =
            self.registry.intake.staged().get(position)
        else {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        };
        if registration.key != input.key || registration.caller != input.caller {
            return Err(JointReceiptInstallRefusal::SubjectMismatch);
        }
        if let Some(at) = row.first_call {
            let Mutation::ObserveInstanceSemantic(first) = &self.registry.intake.staged()[at]
            else {
                unreachable!("the index borrows the original immutable staging rows");
            };
            if first.collected_origin() != input.collected_origin() || first.caller != input.caller
            {
                return Err(JointReceiptInstallRefusal::SubjectMismatch);
            }
        }
        Ok((position, row.fits))
    }

    /// Whether this validated input names a healthy duplicate: the key
    /// already holds an installed non-S1Only feed and can no longer
    /// upgrade. Call only after `validated_position` succeeds.
    pub(super) fn is_healthy_duplicate(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.held_feed_is_healthy_duplicate(input)
    }

    /// Read-only healthy-duplicate probe for the coordinator: true only
    /// when the full validated guards pass and the key is a healthy
    /// duplicate that `position` would name AlreadySelected. No latch,
    /// no storage, no state change — the per-key path calls this before
    /// any witness allocation so a duplicate never re-offers.
    pub(crate) fn peek_healthy_duplicate(
        &self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> bool {
        self.validated_position(input, window).is_ok() && self.is_healthy_duplicate(input)
    }

    pub(super) fn position(
        &mut self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<usize, JointReceiptInstallRefusal> {
        let (position, fits) = self.validated_position(input, window)?;
        // A birth offer for a key already holding an installed
        // non-S1Only feed is a healthy duplicate: name it
        // AlreadySelected exactly, never as capacity — the
        // coordinator leaves it final, with no deferral, no
        // re-offer and no eviction of the healthy feed.
        if self.is_healthy_duplicate(input) {
            return Err(JointReceiptInstallRefusal::AlreadySelected);
        }
        // An untouched registered row holds its slot already: its
        // first call's birth selects Joint in place instead of
        // minting, so the fits gate admits it without new capacity.
        // A doomed-awaiting row likewise needs no new slot: the drain
        // reseeds Joint in place (disposing its backlog first,
        // counted). Any other row that fits nowhere and can no
        // longer upgrade refuses here: an unheld row past the table
        // limit is genuine capacity pressure, while an S1Only-held
        // drained row that can neither upgrade nor reseed could never
        // consume the grant its late birth would reserve — its birth
        // defers for a bounded re-offer instead, under its own reason.
        if !fits
            && !self.registry.joint_upgrade_eligible(&input.key)
            && !self.registry.joint_reseed_eligible(&input.key)
            && !self.registry.joint_doomed_awaiting(&input.key)
        {
            // Latch genuine capacity walls only: a held row refuses
            // for drain state (it needs no slot), so it must not
            // occupy the first-arm diagnostic slot and mask a later
            // real capacity arm. Held rows stash their upgrade-block
            // reason instead (distinct values rowed once each at the
            // coordinator): diagnostics only, never authority, and
            // never a staged mutation mid-plan (the plan validates
            // staged lengths).
            if !self.registry.instance_state.by_key.contains_key(&input.key) {
                self.registry.latch_birth_capacity("fits");
                return Err(JointReceiptInstallRefusal::Capacity);
            }
            let blocker = self
                .registry
                .joint_upgrade_block(&input.key)
                .unwrap_or_else(|| "joint_birth_unknown".into());
            let refusal = if blocker == JOINT_BIRTH_AFTER_CALLS {
                JointReceiptInstallRefusal::CallsBeforeStart
            } else {
                JointReceiptInstallRefusal::RowHeld
            };
            self.registry.instance_state.held_row_blocker = Some(blocker);
            return Err(refusal);
        }
        Ok(position)
    }

    pub(crate) fn reserve(
        &mut self,
        input: &AdmittedInstanceCall,
        window: &JointRegistrationWindow,
    ) -> Result<JointReceiptReservation<'_>, JointReceiptInstallRefusal> {
        let registration = self.position(input, window)?;
        self.registry.reserve_joint_receipt_at(input, registration)
    }

    /// The plan holds the registry's exclusive borrow: route
    /// the caller's feed probe through it while a plan is live.
    pub(crate) fn admitted_feed_is_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.admitted_feed_is_s1only(input)
    }

    /// Route the drain-doom probe through the live plan (same
    /// borrow rule as above).
    pub(crate) fn joint_reselect_segment_doomed(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.registry
            .joint_reselect_segment_doomed(input, new_proof)
    }

    /// Route the stuck-bar probe through the live plan (same borrow
    /// rule as above).
    pub(crate) fn joint_reselect_stuck_barred(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.registry.joint_reselect_stuck_barred(input, new_proof)
    }

    /// Route the unhealthy-window probe through the live plan (same
    /// borrow rule as above).
    pub(crate) fn joint_reselect_unhealthy(&self, input: &AdmittedInstanceCall) -> bool {
        self.registry.joint_reselect_unhealthy(input)
    }
}

impl crate::discovery::caller_registry::CallerRegistry {
    /// Record the first birth-registration `Capacity` arm plus the
    /// table sizes then. Diagnostics only: set once, never read by
    /// any admission, grant or seal decision.
    pub(super) fn latch_birth_capacity(&mut self, arm: &'static str) {
        if self.instance_state.first_birth_capacity.is_none() {
            self.instance_state.first_birth_capacity = Some(BirthCapacityLatch {
                arm,
                records: self.instance_state.records.len(),
                grants: self.grants.joint_grants.len(),
                negatives: self.instance_state.negatives.len(),
            });
        }
    }

    /// First birth-registration `Capacity` arm and table sizes
    /// (diagnostics).
    pub(crate) fn first_birth_capacity(&self) -> Option<BirthCapacityLatch> {
        self.instance_state.first_birth_capacity
    }

    /// Take the latest held-row blocker stashed by the
    /// fits arm when it differs from the last rowed value
    /// (distinct-value bound; diagnostics only, never authority).
    pub(crate) fn take_held_row_blocker_if_new(&mut self) -> Option<String> {
        let latest = self.instance_state.held_row_blocker.clone()?;
        if self.instance_state.held_row_blocker_rowed.as_ref() == Some(&latest) {
            return None;
        }
        self.instance_state.held_row_blocker_rowed = Some(latest.clone());
        Some(latest)
    }
}

#[cfg(test)]
impl CallerRegistry {
    /// Only the first-allocation prerequisite, not a receipt reservation or a
    /// grant installer. The actual borrowed New stays with the caller.
    pub(crate) fn joint_grant_initial_allocation_for_test(
        &self,
        input: &AdmittedInstanceCall,
    ) -> Option<(usize, usize)> {
        if !self.grants.joint_grants.is_empty() || self.grants.joint_grants.capacity() != 0 {
            return None;
        }
        let text_len = match &input.key.module {
            ModuleKey::Physical { sha256, .. } => sha256.as_ref().map_or(0, String::len),
            ModuleKey::Unidentified { path } => path.len(),
        };
        let empty = JointGrantTableAllocation::for_entries(0)?;
        let first = empty.next_growth(1)?;
        let visible_payload = std::mem::size_of::<JointGrantEntry>()
            .checked_mul(first.capacity)?
            .checked_add(text_len)?;
        Some((
            visible_payload,
            empty.resize_peak_charge(first, 1, text_len)?,
        ))
    }
}
