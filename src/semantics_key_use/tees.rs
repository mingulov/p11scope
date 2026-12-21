//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

/// A sink tee: every effect feeds the key-use reducer and the outer
/// sink. Used by [`JointStaging::apply_seal`] so one replay drives
/// both consumers from the same single pass.
pub(crate) struct KeyUseTee<'a, S: OperationSink> {
    pub(super) outer: &'a mut S,
    pub(super) keyuse: &'a mut KeyUseReducer,
    pub(super) instance: RegistryInstanceId,
    /// Prospective-association ledgers (N1c): the shared owner when
    /// present, else the scene fallback; ends release to the minter.
    pub(super) shared: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    pub(super) fallback: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    pub(super) source: Option<&'a crate::semantics_objects::journal::StagedResourceOrigin>,
}

impl<'a, S: OperationSink> KeyUseTee<'a, S> {
    /// Tee one reduction's effects into the shared reducer plus an
    /// outer sink (the registry's guarded Joint arm uses a
    /// no-op outer: effects feed only the reducer there).
    pub(crate) fn new(
        outer: &'a mut S,
        keyuse: &'a mut KeyUseReducer,
        instance: RegistryInstanceId,
        shared: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Self {
        Self {
            outer,
            keyuse,
            instance,
            shared,
            fallback,
            source: None,
        }
    }
}

impl<S: OperationSink> OperationSink for KeyUseTee<'_, S> {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        self.keyuse.observe_effect_from_stage(
            self.instance,
            &effect,
            self.shared.as_deref_mut(),
            self.fallback.as_deref_mut(),
            self.source,
        );
        self.outer.emit(effect);
    }
}

/// Budgeted-disposal tee: `Ended` terminals feed the preserved
/// reducer with their fallback association releases queued for the
/// shared leaf budget (never a synchronous index walk). Other
/// effects (which the budgeted invalidation never emits, but a
/// future retire scope might) fall back to immediate disposal-mint
/// handling with the fallback ledger. Preserves terminal reasons
/// and effect order (the caller drains the queue FIFO before
/// absorbing).
pub(crate) struct DisposalTee<'a> {
    pub(super) keyuse: &'a mut KeyUseReducer,
    pub(super) instance: RegistryInstanceId,
    pub(super) assoc_queue: &'a mut VecDeque<u64>,
    pub(super) captured: &'a mut VecDeque<OperationEffect>,
}

impl<'a> DisposalTee<'a> {
    pub(crate) fn new(
        keyuse: &'a mut KeyUseReducer,
        instance: RegistryInstanceId,
        assoc_queue: &'a mut VecDeque<u64>,
        captured: &'a mut VecDeque<OperationEffect>,
    ) -> Self {
        Self {
            keyuse,
            instance,
            assoc_queue,
            captured,
        }
    }
}

impl OperationSink for DisposalTee<'_> {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        match &effect {
            OperationEffect::Ended {
                id,
                outcome,
                length,
                corroboration,
                ..
            } => {
                self.keyuse.observe_ended_queued_for_disposal(
                    self.instance,
                    id,
                    outcome,
                    length,
                    corroboration,
                    self.assoc_queue,
                );
            }
            // Retire and invalidation cursors emit only `Ended`; a
            // `Started` (today unreachable here) captures FIFO for the
            // budgeted mint drain instead of minting synchronously, so
            // no disposal path can walk a mint unbudgeted.
            OperationEffect::Started { .. } => {
                self.captured.push_back(effect);
            }
            _ => {
                self.keyuse
                    .observe_effect_from_stage(self.instance, &effect, None, None, None);
            }
        }
    }
}

/// Capturing sink for one head's synchronous observe: the effects
/// queue FIFO into the drain instead of minting synchronously, so a
/// fallback mint never walks unbounded inside the atomic region.
/// Bounded by the head's own effects (a Bounded head touches O(1)
/// machines, so at most a few effects).
pub(super) struct CaptureSink {
    pub(super) effects: Vec<OperationEffect>,
}
