//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! How far the loss of one call reaches. Every place that loses a call asks
//! here, whether the call never found its program or was refused later.

use super::*;
use crate::semantics_objects::journal::JournalAdapter;

/// Whose key histories may have a hole after a lost call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in super::super) enum LossReach {
    /// Nobody's: another program than the bound ones made the call.
    OtherCaller,
    /// Nobody's: the journal never began a history of this bound process. It
    /// will begin behind the loss.
    BeforeItsHistory,
    /// Those of the process that made the call.
    ItsHistories,
    /// Everybody's: the process is unknown.
    Everyone,
}

impl LossReach {
    pub(in super::super) fn spares_the_others(self) -> bool {
        self != Self::Everyone
    }

    pub(in super::super) fn of(
        bindings: &semantics::SemanticBindingSet,
        journal: &JournalAdapter,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Self {
        if bindings.proves_unbound_caller(domain, image) {
            return Self::OtherCaller;
        }
        if image.task_cookie == 0 {
            return Self::Everyone;
        }
        if journal.has_history_of(image.task_cookie) {
            return Self::ItsHistories;
        }
        let refused =
            |image: ImageIdentity| journal.image_refused((image.task_cookie, image.exec_id));
        if bindings.proves_refused_other_caller(domain, image, refused) {
            Self::OtherCaller
        } else if bindings.find_by_image(domain, image).is_some() {
            Self::BeforeItsHistory
        } else {
            Self::Everyone
        }
    }

    pub(in super::super) fn of_bound(
        bindings: &semantics::SemanticBindingSet,
        journal: &JournalAdapter,
        caller: CallerId,
    ) -> Self {
        bindings.get(caller).map_or(Self::Everyone, |bound| {
            Self::of(bindings, journal, bound.domain(), bound.image())
        })
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(in super::super) fn loss_reach(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> LossReach {
        let journal = self.joint_capture.adapter();
        LossReach::of(&self.semantic_bindings, journal, domain, image)
    }

    /// End what the lost calls of these processes reach. Their histories end
    /// with the records read next. One without a history is refused, so that
    /// its history begins only behind the loss: if it is bound, or binds soon,
    /// it is accepted again.
    pub(in super::super) fn end_at_loss(
        &mut self,
        domain: NativeDomainId,
        images: &BTreeSet<(u64, u64)>,
    ) {
        let adapter = self.joint_capture.adapter_mut();
        let mut fresh = Vec::new();
        for image in images {
            adapter.end_histories_of(image.0);
            let stood = adapter.refusal_stands(*image);
            if adapter.refuse_other_caller_image(*image) && !stood {
                fresh.push(*image);
            }
        }
        if self
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.domain == domain)
        {
            self.await_acceptance(domain, fresh);
        }
    }
}
