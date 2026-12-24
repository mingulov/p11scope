//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/bindings.rs

use super::*;

/// One accepted semantic caller: its physical provider associations bound to
/// the original retained caller custody (one original shared pidfd Arc)
/// and this Detailed domain's fresh full image. Move-only coordinator
/// proof: private fields, redacted Debug, no Clone/Default/from_parts.
/// Equal numeric cookies from other producers never satisfy this binding:
/// every ticket comparison carries its domain.
pub(crate) struct SemanticCallerBinding {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) caller: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) domain: NativeDomainId,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) image: ImageIdentity,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) pin: Arc<PidPin>,
    /// The caller is still proven inside the observed scope.
    scope_current: bool,
    /// The loss of the scope was told once in the semantic tail.
    scope_cut: bool,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) providers:
        SemanticProviderAssociations,
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator::semantics) reference_module:
        Option<ModuleKey>,
}

/// Raised by every change that the search for absent callers must see. Each
/// step that makes such a change takes it, so no caller can forget it.
#[derive(Default)]
pub(in crate::discovery::engine::inventory_coordinator::semantics) struct AbsenceRevision(u64);

impl AbsenceRevision {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn get(&self) -> u64 {
        self.0
    }
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn raise(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }
}

/// Exact requested slot allocation: reserve the full replacement while the
/// old box and its lease remain live. Geometric growth bounds retained spare
/// slots; each allocation's actual slice length is the charged capacity.
pub(in crate::discovery::engine::inventory_coordinator::semantics) struct SemanticProviderAssociations
{
    pub(in crate::discovery::engine::inventory_coordinator::semantics) slots:
        Box<[Option<SemanticProviderTarget>]>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) len: usize,
    capacity_lease: Option<ResourceLease>,
}

impl SemanticProviderAssociations {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn new() -> Self {
        Self {
            slots: Box::default(),
            len: 0,
            capacity_lease: None,
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn iter(
        &self,
    ) -> impl Iterator<Item = &SemanticProviderTarget> {
        self.slots[..self.len].iter().map(|slot| {
            slot.as_ref()
                .expect("accepted provider slots are contiguous")
        })
    }

    fn capacity_charge(capacity: usize) -> Option<usize> {
        capacity
            .checked_mul(std::mem::size_of::<Option<SemanticProviderTarget>>())?
            .checked_add(OWNED_ALLOCATION_PADDING)
    }

    /// The caller checks the capture-wide association limit before growth.
    /// Exact reproof needs no additional slot and retains old proof until now.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn insert(
        &mut self,
        provider: SemanticProviderTarget,
        registry: &CallerRegistry,
    ) -> Result<(), SemanticBindingRefusal> {
        let existing = self.iter().position(|old| old.same_association(&provider));
        if let Some(at) = existing {
            self.slots[at] = Some(provider);
            return Ok(());
        }
        if self.iter().any(|old| old.conflicts_with(&provider)) {
            return Err(SemanticBindingRefusal::ModuleConflict);
        }
        if self.len >= MAX_INSTANCES {
            return Err(SemanticBindingRefusal::Capacity);
        }
        if self.len == self.slots.len() {
            let capacity = self
                .slots
                .len()
                .max(1)
                .checked_mul(if self.slots.is_empty() { 1 } else { 2 })
                .filter(|capacity| *capacity <= MAX_INSTANCES)
                .ok_or(SemanticBindingRefusal::Capacity)?;
            let charge = Self::capacity_charge(capacity).ok_or(SemanticBindingRefusal::Capacity)?;
            let lease = registry
                .reserve_semantic_storage(charge)
                .map_err(|_| SemanticBindingRefusal::Capacity)?;
            let mut allocation =
                Box::<[Option<SemanticProviderTarget>]>::new_uninit_slice(capacity);
            for slot in allocation.iter_mut() {
                slot.write(None);
            }
            // SAFETY: every element above is initialized to a valid None.
            let mut slots = unsafe { allocation.assume_init() };
            for (old, new) in self.slots.iter_mut().zip(slots.iter_mut()) {
                *new = old.take();
            }
            self.slots = slots; // free the old allocation before its charge
            self.capacity_lease = Some(lease);
        }
        self.slots[self.len] = Some(provider);
        self.len += 1;
        Ok(())
    }
}

impl std::fmt::Debug for SemanticCallerBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SemanticCallerBinding(<private>)")
    }
}

impl SemanticCallerBinding {
    pub(crate) fn caller(&self) -> CallerId {
        self.caller
    }
    pub(crate) fn provider_for_endpoint(
        &self,
        endpoint: Endpoint,
    ) -> Option<&SemanticProviderTarget> {
        self.providers
            .iter()
            .find(|provider| provider.matches(endpoint))
    }
    pub(crate) fn provider_for_file(&self, file_slot: u32) -> Option<&SemanticProviderTarget> {
        let mut providers = self
            .providers
            .iter()
            .filter(|provider| provider.has_file_slot(file_slot));
        let provider = providers.next()?;
        providers.next().is_none().then_some(provider)
    }

    /// Old algorithm fixtures have exactly one reference module, never
    /// production authority. Ambiguous real bindings cannot select a first.
    #[cfg(test)]
    pub(crate) fn reference_single_provider_module(&self) -> &ModuleKey {
        assert!(
            self.providers.len <= 1,
            "multiple providers require exact endpoint selection"
        );
        self.providers
            .iter()
            .next()
            .map(SemanticProviderTarget::module)
            .or(self.reference_module.as_ref())
            .expect("single-provider reference fixture")
    }

    /// Existing scripted reducer fixtures carry only this reference module.
    /// An actual owner binding can never fall back here on a bad endpoint.
    #[cfg(test)]
    pub(crate) fn reference_fixture_module(&self) -> Option<&ModuleKey> {
        if self.providers.len != 0 {
            assert!(self.reference_module.is_none());
            return None;
        }
        self.reference_module.as_ref()
    }
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    /// The stable custody Arc, shared (never re-duplicated) with H0
    /// refresh/ticks and physical-gap episodes.
    pub(crate) fn pin(&self) -> Arc<PidPin> {
        self.pin.clone()
    }
    pub(crate) fn scope_current(&self) -> bool {
        self.scope_current
    }

    /// The loss was told: nothing more is said until the scope is back.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn scope_loss_told(
        &self,
    ) -> bool {
        !self.scope_current && self.scope_cut
    }

    /// The caller is no longer proven inside the observed scope.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn suspend_scope(
        &mut self,
        revision: &mut AbsenceRevision,
    ) {
        self.set_scope(false, false, revision);
    }

    /// The loss of the scope is told now.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn cut_scope(
        &mut self,
        revision: &mut AbsenceRevision,
    ) {
        self.set_scope(self.scope_current, true, revision);
    }

    /// Track a later loss anew. This does not restore the scope.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn clear_scope_cut(
        &mut self,
        revision: &mut AbsenceRevision,
    ) {
        self.set_scope(self.scope_current, false, revision);
    }

    /// The caller is proven inside the scope. The same proof again changes
    /// nothing, so an idle search is not started again.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn restore_scope(
        &mut self,
        revision: &mut AbsenceRevision,
    ) {
        self.set_scope(true, false, revision);
    }

    fn set_scope(&mut self, current: bool, cut: bool, revision: &mut AbsenceRevision) {
        if (self.scope_current, self.scope_cut) != (current, cut) {
            (self.scope_current, self.scope_cut) = (current, cut);
            revision.raise();
        }
    }

    /// A caller that is proven inside the scope now.
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn proven(
        caller: CallerId,
        domain: NativeDomainId,
        image: ImageIdentity,
        pin: Arc<PidPin>,
        providers: SemanticProviderAssociations,
    ) -> Self {
        Self {
            caller,
            domain,
            image,
            pin,
            scope_current: true,
            scope_cut: false,
            providers,
            #[cfg(test)]
            reference_module: None,
        }
    }

    /// Tests-only binding: conversion tests script modules (including
    /// unidentified ones production proof refuses) that binding proof
    /// never accepts, to pin the conversion refusals above it.
    #[cfg(test)]
    pub(crate) fn scripted(
        caller: CallerId,
        module: ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
        pin: Arc<PidPin>,
    ) -> Self {
        let providers = SemanticProviderAssociations::new();
        Self {
            reference_module: Some(module),
            ..Self::proven(caller, domain, image, pin, providers)
        }
    }
}

/// Finite semantic-binding refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // Task5 lane loop binds callers.
pub(crate) enum SemanticBindingRefusal {
    NoLiveCaller,
    MappingIncomplete,
    DomainConflict,
    ModuleConflict,
    OwnerRefused(SemanticRefusal),
    ImageUnproven(UnboundReason),
    Capacity,
}

impl SemanticBindingRefusal {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::NoLiveCaller => "no_live_caller",
            Self::MappingIncomplete => "mapping_incomplete",
            Self::DomainConflict => "domain_conflict",
            Self::ModuleConflict => "module_conflict",
            Self::OwnerRefused(reason) => reason.code(),
            Self::ImageUnproven(reason) => reason.code(),
            Self::Capacity => "capacity",
        }
    }
}

impl std::fmt::Display for SemanticBindingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Full display: a wrapped attachment refusal keeps its site in
        // gap reasons; every other variant renders its base code.
        match self {
            Self::OwnerRefused(reason) => write!(f, "{reason}"),
            other => f.write_str(other.code()),
        }
    }
}

/// The original H0 Arc travels only through a retained physical handoff.
/// Refusal moves with it, so another exec cannot turn a known mismatch into
/// a newly duplicated, apparently unrelated candidate.
pub(in crate::discovery::engine::inventory_coordinator) struct SemanticHandoffCustody {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) origin: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) domain: NativeDomainId,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) pin: Arc<PidPin>,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) refusal:
        Option<SemanticBindingRefusal>,
}

impl SemanticHandoffCustody {
    pub(in crate::discovery::engine::inventory_coordinator) fn is_exact(&self) -> bool {
        self.refusal.is_none()
    }

    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn refuse(
        &mut self,
        reason: SemanticBindingRefusal,
    ) {
        self.refusal.get_or_insert(reason);
    }
}

pub(in crate::discovery::engine::inventory_coordinator::semantics) struct PublishedSemanticSuccessor
{
    pub(in crate::discovery::engine::inventory_coordinator::semantics) custody:
        SemanticHandoffCustody,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) incarnation: u32,
    pub(in crate::discovery::engine::inventory_coordinator::semantics) generation:
        crate::inspect_system::MemberGeneration,
}

impl PublishedSemanticSuccessor {
    pub(in crate::discovery::engine::inventory_coordinator::semantics) fn matches(
        &self,
        incarnation: u32,
        generation: &crate::inspect_system::MemberGeneration,
    ) -> bool {
        self.incarnation == incarnation && &self.generation == generation
    }
}
