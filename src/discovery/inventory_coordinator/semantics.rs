//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Sole subset minter over the coordinator's retained, accepted sources.

use super::*;

#[path = "semantics/finalizer.rs"]
mod finalizer;
pub(crate) use self::finalizer::JointAuditCounts;
#[path = "semantics/joint.rs"]
mod joint;
pub(crate) use self::joint::BirthReofferState;
pub(crate) use self::joint::JointCommit;
pub(crate) use joint::BirthReoffer;
pub(crate) use joint::CompletedJointFinish;
pub(crate) use joint::JointLossWindow;
pub(crate) use joint::SealDiagnosis;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use joint::{BIRTHS_TAIL_UNITS_PER_PASS, BirthsTailPass};
#[path = "semantics/promotion.rs"]
mod promotion;
#[cfg(test)]
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::caller_registry::instance_input::{
    AdmittedInstanceCall, CallEvidence, CallStanding, ConversionRefusal, InstanceReason,
    RegistryInstanceId, admit_call_from_evidence, admit_registration_from_coverage,
    finalize_invalidation, tail_loss_from_negative,
};
use crate::discovery::caller_registry::{
    CallLoss, CallerLifecycle, ModuleLifecycle, NoteKind, module_init,
};
use crate::discovery::instances::{MAX_INSTANCES, MAX_PENDING, Route};
#[cfg(test)]
use crate::discovery::native_binding::CallerLookup;
use crate::inventory_promotion::lifecycle::{SelectedActivationProof, SessionNativeCompletion};
use crate::inventory_promotion::{PromotionPair, PromotionRefusal};
use crate::inventory_semantics::selected::ProvisionalSelectedLane;
use crate::inventory_semantics::{
    AdmissionPreparationError, AdmissionUnavailableSite, PreparedSemanticAdmission,
    SemanticProviderTarget,
};
use crate::inventory_semantics::{AttestedSemanticLane, LaneNegative, SemanticRefusal};
use crate::process::PidPin;
use crate::semantic_capture::{
    CurrentReceiptRefusal, Endpoint, InvalidationScope, PhysicalSemanticGap, TickOutcome,
    unjoined_shed_counts,
};
use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, ResourceLease};
pub(super) use finalizer::SessionFinalizerState;
pub(crate) use finalizer::{
    JointPublicationPorts, SessionAuditInput, SessionDisposedAuditInput, SessionH3Finalizer,
    UnauditedH3Take,
};
pub(crate) use joint::BirthDisposeCause;
pub(crate) use joint::BirthReserveArms;
#[cfg(test)]
pub(crate) use joint::ForcePrepareRefusal;
pub(crate) use joint::JointBirthFunnel;
pub(super) use joint::JointCommitInput;
pub(crate) use joint::PreparedSemanticBatch;
use joint::{PendingSemanticBatch, PreparedAdmission, PreparedH3};
use p11scope_ebpf_common::ImageIdentity;
pub(crate) use promotion::{
    PromotionAdmissionReservation, PromotionInstallCapacity, StagedPromotionAdmission,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[path = "semantics/batch_prepare.rs"]
mod batch_prepare;
#[path = "semantics/batch_stage.rs"]
mod batch_stage;
#[path = "semantics/bindings.rs"]
mod bindings;
#[path = "semantics/candidate.rs"]
mod candidate;
#[path = "semantics/joint_domain.rs"]
mod joint_domain;
#[path = "semantics/ring_loss.rs"]
mod ring_loss;
#[path = "semantics/subset.rs"]
mod subset;
#[path = "semantics/tail.rs"]
mod tail;
pub(crate) use self::tail::SemanticTail;

pub(crate) use self::batch_stage::*;
pub(crate) use self::bindings::*;
pub(crate) use self::candidate::*;
pub(crate) use self::joint_domain::*;
pub(crate) use self::subset::*;

owned_state! {
    /// What happened to birth offers this run.
    pub(crate) struct JointBirths {
        /// One-shot forced prepare refusal (test pose): arms one of the
        /// unposeable-triggers gates (duplicate association, capacity
        /// count/bytes overflow) so its variant, funnel field and
        /// terminal row pin end-to-end. Cleared when the gate fires.
        #[cfg(test)]
        test_force_prepare_refusal: Option<semantics::ForcePrepareRefusal>,
        /// Birth-funnel silent drops this run (diagnostics): every
        /// sighting offer dropped at a gate that names no per-birth gap,
        /// by gate. Offers formed minus births installed must equal
        /// these plus birth-gap recordings. Saturating; instrumentation
        /// only, never authority.
        joint_birth_funnel: semantics::JointBirthFunnel,
        /// Births installed this run (diagnostics): the association's
        /// installed dispositions accumulated. Saturating.
        joint_births_installed: u64,
    }
}

impl JointBirths {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(test)]
            test_force_prepare_refusal: None,
            joint_birth_funnel: semantics::JointBirthFunnel::default(),
            joint_births_installed: 0,
        }
    }
}

#[cfg(test)]
impl InventoryCoordinator<OsProcessSource> {
    /// Bind one semantic caller through retained custody: the caller must
    /// be the live incarnation for its pid with its original pin, the
    /// Detailed domain must currently prove the full image through that
    /// same pin, and the caller's mapping of the target module must be
    /// completely established, bracketed by fresh same-custody queries.
    /// The original pidfd is duplicated once; re-proving the same binding
    /// reuses the stored Arc without another duplication.
    pub(crate) fn bind_semantic_caller(
        &mut self,
        caller: CallerId,
        module: ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
        identity: &mut dyn NativeIdentity<PidPin>,
    ) -> Result<(), SemanticBindingRefusal> {
        use SemanticBindingRefusal as Refusal;
        let pid = match self.checked_binding_pid(caller, &module, domain, image, identity)? {
            None => return Ok(()),
            Some(pid) => pid,
        };
        // The single duplication, only on the accept path: the stored Arc
        // is then shared with H0 refresh/ticks and gap episodes.
        let pin = self
            .adapter
            .live_pin(pid)
            .and_then(|(_, pin)| pin.try_clone().ok())
            .map(Arc::new)
            .ok_or(Refusal::ImageUnproven(UnboundReason::CallerExited))?;
        self.semantic_bindings.insert(SemanticCallerBinding {
            caller,
            domain,
            image,
            pin,
            scope_current: true,
            suspension_cut: false,
            providers: SemanticProviderAssociations::new(),
            reference_module: Some(module),
        })?;
        // Name the bind-while-refused before the lift: the binding
        // landed while refused, and the gap row stays as residue.
        name_refused_image_binding(
            &mut self.registry,
            self.joint_capture.adapter(),
            caller,
            image,
        );
        self.accept_late_binding(domain, image);
        Ok(())
    }

    /// Bind one semantic caller through H0 refresh custody: identical proof
    /// to [`bind_semantic_caller`](Self::bind_semantic_caller), but the
    /// stored Arc is the exact one the caller gives H0's `refresh_candidate`,
    /// never a re-duplication. H0's `ptr_eq` gates refuse any other Arc.
    /// Re-proof of an accepted binding keeps the stored Arc.
    pub(crate) fn bind_semantic_caller_with_pin(
        &mut self,
        caller: CallerId,
        module: ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
        identity: &mut dyn NativeIdentity<PidPin>,
        pin: Arc<PidPin>,
    ) -> Result<(), SemanticBindingRefusal> {
        match self.checked_binding_pid(caller, &module, domain, image, identity)? {
            None => Ok(()),
            Some(_) => {
                self.semantic_bindings.insert(SemanticCallerBinding {
                    caller,
                    domain,
                    image,
                    pin,
                    scope_current: true,
                    suspension_cut: false,
                    providers: SemanticProviderAssociations::new(),
                    reference_module: Some(module),
                })?;
                name_refused_image_binding(
                    &mut self.registry,
                    self.joint_capture.adapter(),
                    caller,
                    image,
                );
                self.accept_late_binding(domain, image);
                Ok(())
            }
        }
    }

    /// The shared bind check-and-prove prologue: the caller must be the
    /// live incarnation for its pid, with its original pin and a fully
    /// established mapping bracketed by fresh same-custody queries. An
    /// accepted binding re-proves in place (`None`: nothing to insert);
    /// otherwise the fresh proof passed for the returned pid.
    fn checked_binding_pid(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
        identity: &mut dyn NativeIdentity<PidPin>,
    ) -> Result<Option<u32>, SemanticBindingRefusal> {
        use SemanticBindingRefusal as Refusal;
        // The live incarnation for its pid: a reused pid number names
        // another incarnation or none, never this binding.
        let pid = {
            let record = self.adapter.record(caller).ok_or(Refusal::NoLiveCaller)?;
            if record.retired {
                return Err(Refusal::NoLiveCaller);
            }
            record.pid
        };
        if self.adapter.live_id(pid) != Some(caller) {
            return Err(Refusal::NoLiveCaller);
        }
        // An accepted binding re-proves in place: the same domain, image
        // and module reuse the stored Arc. Anything else refuses: one
        // binding per caller mirrors H0's per-cookie association, so a
        // second module refuses rather than misattributing its calls.
        if let Some(existing) = self.semantic_bindings.get(caller) {
            if existing.domain() != domain {
                return Err(Refusal::DomainConflict);
            }
            if existing.image() != image {
                return Err(Refusal::ImageUnproven(UnboundReason::ExecAmbiguous));
            }
            if existing.reference_single_provider_module() != module {
                return Err(Refusal::ModuleConflict);
            }
            self.prove_binding(caller, pid, module, domain, image, identity)?;
            return Ok(None);
        }
        self.prove_binding(caller, pid, module, domain, image, identity)?;
        Ok(Some(pid))
    }

    /// Fresh proof for one binding: a proven current sighting in this
    /// Detailed domain through the live pin, a completely established
    /// mapping read, and a second fresh sighting bracketing that read.
    /// Every ticket comparison carries its domain, so equal numeric
    /// cookies from Inventory, foreign or other Detailed producers never
    /// satisfy this proof.
    fn prove_binding(
        &self,
        caller: CallerId,
        pid: u32,
        module: &ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
        identity: &mut dyn NativeIdentity<PidPin>,
    ) -> Result<(), SemanticBindingRefusal> {
        use SemanticBindingRefusal as Refusal;
        if matches!(module, ModuleKey::Unidentified { .. }) {
            return Err(Refusal::MappingIncomplete);
        }
        let request = CurrentBindingRequest {
            caller,
            pid,
            image: DomainCookie::new(domain, image.task_cookie),
            exec_id: image.exec_id,
        };
        let lookup = &self.adapter as &dyn CallerLookup<PidPin>;
        let sighted = self
            .binder
            .sight_current_binding(request, lookup, identity)
            .map_err(Refusal::ImageUnproven)?;
        match self.binder.check_current_binding(&sighted) {
            CurrentBindingCheck::Proven => {}
            CurrentBindingCheck::Pending => {
                return Err(Refusal::ImageUnproven(UnboundReason::EvidenceIncomplete));
            }
            CurrentBindingCheck::Rejected(reason) => {
                return Err(Refusal::ImageUnproven(reason));
            }
        }
        let mapped = self
            .registry
            .module_id_for(module)
            .and_then(|id| self.registry.edge(caller, id))
            .is_some_and(|edge| edge.mapping == MappingState::Mapped);
        if !mapped {
            return Err(Refusal::MappingIncomplete);
        }
        self.binder
            .sight_current_binding(request, lookup, identity)
            .map(|_| ())
            .map_err(Refusal::ImageUnproven)
    }
}

#[cfg(test)]
impl crate::semantics_objects::journal::H3EvidenceSource
    for InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>
{
    fn take_h3_disposition(&mut self) -> crate::semantics_objects::journal::H3DispositionEvidence {
        InventoryCoordinator::take_h3_disposition(self)
    }
}

#[cfg(test)]
impl crate::semantics_objects::journal::H3FinalizerPort
    for InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>
{
    fn acknowledge_h3_void(
        &mut self,
        acknowledgement: crate::semantics_objects::journal::H3VoidAcknowledgement,
    ) {
        // Legacy algorithm fixtures have independently constructed shell
        // lanes and adapter scenes. They do not claim Session qualification;
        // production has only the exact-pair borrowed port above.
        if let Some(state) = self.semantic_finalizer.as_mut() {
            let voided_below = acknowledgement.for_legacy_test();
            state.h3_acked_below = state.h3_acked_below.max(voided_below);
        }
    }
}

#[cfg(test)]
pub(crate) fn engine_for_test(
    manifests: Vec<Manifest>,
    modules: Vec<ReconciledModule>,
    pins: PinnedObjects,
) -> Engine {
    let budget = crate::capacity::inventory_endpoint_budget(None).unwrap();
    let mut engine = Engine::inventory(
        inventory_config(budget).unwrap(),
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
    )
    .unwrap();
    engine.publish.plan = plan::build_from_sources_for_policy(
        &modules,
        &manifests,
        &pins,
        plan::AdmissionPolicy::Inventory(budget),
    );
    engine.inputs.manifests = manifests;
    engine.publish.modules = modules;
    engine.publish.pinned = pins;
    engine
}

#[cfg(test)]
#[path = "semantics/binding_window_tests.rs"]
mod binding_window_tests;

#[cfg(test)]
#[path = "semantics/finalizer_history_tests.rs"]
mod finalizer_history_tests;

#[cfg(test)]
#[path = "semantics/promotion_lifecycle_tests.rs"]
mod promotion_lifecycle_tests;

#[cfg(test)]
#[path = "semantics/module_init_seam_tests.rs"]
mod module_init_seam_tests;
