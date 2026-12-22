//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallEvidence {
    /// Consume the unique call. `None` unless the call joined an instance
    /// with a timeline token; pending and unknown routes convert nothing.
    pub(crate) fn from_routed(call: RoutedCall) -> Option<Self> {
        let Route::Joined(router) = call.route() else {
            return None;
        };
        let token = call.token()?;
        let domain = call.domain();
        let image = call.image();
        let endpoint = call.endpoint();
        let event = call.record().event;
        let joint_resource = call.joint_resource();
        let collected_origin = call.collected_origin();
        let object = call.into_object_tail();
        Some(Self {
            domain,
            image,
            token,
            router,
            endpoint,
            event,
            object,
            joint_resource,
            collected_origin,
        })
    }

    /// Tests-only observation of the moved tail: production reads it only
    /// through the consuming admission in this module.
    #[cfg(test)]
    pub(crate) fn object_tail(&self) -> Option<&ValidatedObjectCall> {
        self.object.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        token: u64,
        router: InstanceId,
        endpoint: Option<Endpoint>,
        event: Event,
    ) -> Self {
        Self {
            domain,
            image,
            token,
            router,
            endpoint,
            event,
            object: None,
            joint_resource: None,
            collected_origin: None,
        }
    }

    /// When the call returned, on the kernel's clock.
    pub(crate) fn call_ns(&self) -> u64 {
        self.event.ts_ns
    }

    /// Binding lookup and position ordering read these; conversion still
    /// consumes the whole owned evidence.
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }

    pub(crate) fn token(&self) -> u64 {
        self.token
    }

    pub(crate) fn router(&self) -> InstanceId {
        self.router
    }

    /// Tap facts for a refused Joined call, read before the consuming
    /// conversion: the endpoint plus the event's slot and return.
    /// `None` without an endpoint.
    pub(crate) fn refused_init_facts(&self) -> Option<(Endpoint, u32, u64)> {
        self.endpoint
            .map(|endpoint| (endpoint, self.event.slot, self.event.rv))
    }
}

/// Reduction standing for one call: a validated current-partition proof
/// or a finite historical-only reason.
pub(crate) enum CallStanding<'a> {
    Current(&'a LaneCoverage),
    Historical(InstanceReason),
}

/// Finite conversion refusal: the finalizer records it through the
/// audited path and stages no envelope for the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConversionRefusal {
    Domain,
    Custody,
    Slot,
    /// A canonical count-only setup call (`C_GetFunctionList`,
    /// `C_GetSlotList`, ...): the attested, unambiguous slot of one name
    /// whose own descriptor is COUNT_ONLY and which the journal proves
    /// irrelevant to object proof. It carries no semantic facts, so it
    /// refuses like any count-only slot (same public `slot` code), but
    /// it is not lost history: H3 disposes its position.
    CountOnlyIrrelevant,
    Coverage,
    Position,
    Module,
}

impl ConversionRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Custody => "custody",
            Self::Slot | Self::CountOnlyIrrelevant => "slot",
            Self::Coverage => "coverage",
            Self::Position => "position",
            Self::Module => "module",
        }
    }

    /// Whether H3 disposes the refused call's H0 position instead of
    /// shedding it as a loss barrier. Only a proved-irrelevant count-only
    /// setup call is disposed; every other refusal may hide a call the
    /// object proof relies on, so it stays loss.
    pub(crate) const fn disposes_h3_position(self) -> bool {
        matches!(self, Self::CountOnlyIrrelevant)
    }
}

/// `joint_seal_<label>_<class>`: the reason naming one seal failure that
/// ended a Joint feed, from the frozen [`JournalGap::label`] vocabulary
/// (never the `Debug` spelling) and the H9 class (`history_loss`,
/// `fallback`).
///
/// [`JournalGap::label`]: crate::semantics_objects::journal::JournalGap::label
pub(super) fn joint_seal_reason(
    gap: crate::semantics_objects::journal::JournalGap,
    class: &str,
) -> String {
    format!("joint_seal_{}_{class}", gap.label())
}

/// The disclosure for one ended Joint feed: S1 stays, Joint key
/// operations for `caller` are unavailable, and `reason` names the
/// ending (`joint_seal_*` or `joint_fallback_*`).
pub(super) fn joint_ended_gap(caller: CallerId, reason: String) -> RegistryGap {
    RegistryGap {
        caller: Some(caller),
        module: None,
        pid: None,
        subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    }
}

/// Slice D: bind one validated tail to its attested slot name. Only a
/// tail whose descriptor is the slot function's ordinal + 1 survives;
/// anything else (including unknown names) drops the tail while the
/// base call is unaffected.
pub(super) fn bound_object_tail(
    slot_name: &str,
    tail: Option<ValidatedObjectCall>,
) -> Option<ValidatedObjectCall> {
    match tail {
        Some(tail) => {
            let bound = crate::kinds::function_id(slot_name)
                .is_some_and(|id| tail.descriptor_index() == id + 1);
            bound.then_some(tail)
        }
        None => None,
    }
}

/// Select only a retained physical association. The explicit legacy
/// fixture seam has no production build and never applies to an owner
/// binding with real provider targets, including a bad endpoint.
pub(super) fn provider_module_for_endpoint(
    binding: &SemanticCallerBinding,
    endpoint: Endpoint,
) -> Option<&ModuleKey> {
    let module = binding
        .provider_for_endpoint(endpoint)
        .map(|provider| provider.module());
    #[cfg(test)]
    let module = module.or_else(|| binding.reference_fixture_module());
    module
}

pub(super) fn provider_module_for_file(
    binding: &SemanticCallerBinding,
    file_slot: u32,
) -> Option<&ModuleKey> {
    let module = binding
        .provider_for_file(file_slot)
        .map(|provider| provider.module());
    #[cfg(test)]
    let module = module.or_else(|| binding.reference_fixture_module());
    module
}
