//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

/// Convert one owned call: assemble the full key from proofs, decode the
/// verbatim record facts, and decide current versus historical-only
/// reduction. `barrier` is the narrowest staged loss ordinal covering
/// this scope in the same publication, if any: a call at or before it is
/// historical even with a validated current proof. No legacy physical
/// reduction happens here; the legacy reducer is never touched.
pub(crate) fn admit_call_from_evidence(
    evidence: CallEvidence,
    binding: &SemanticCallerBinding,
    subset: &AttestedSubset,
    standing: CallStanding<'_>,
    barrier: Option<u64>,
) -> Result<AdmittedInstanceCall, ConversionRefusal> {
    if evidence.domain != binding.domain() {
        return Err(ConversionRefusal::Domain);
    }
    if evidence.image != binding.image() {
        return Err(ConversionRefusal::Custody);
    }
    if evidence.token == 0 {
        return Err(ConversionRefusal::Position);
    }
    let endpoint = evidence.endpoint.ok_or(ConversionRefusal::Slot)?;
    let module =
        provider_module_for_endpoint(binding, endpoint).ok_or(ConversionRefusal::Module)?;
    if matches!(module, ModuleKey::Unidentified { .. }) {
        return Err(ConversionRefusal::Module);
    }
    let plan = subset.plan();
    let slot = plan
        .slots
        .iter()
        .find(|slot| slot.index == evidence.event.slot)
        .ok_or(ConversionRefusal::Slot)?;
    if slot.object != endpoint.object || slot.file_offset != endpoint.offset {
        return Err(ConversionRefusal::Slot);
    }
    if !subset.proves_provider_module(endpoint.object, module) {
        return Err(ConversionRefusal::Module);
    }
    // Descriptor authority comes only from the attested plan: one
    // canonical operator-attested name, unambiguous, never count-only.
    // The flags below are derived from these checks, never selected.
    if !slot.semantic_authorized || slot.aliased || slot.semantic_ambiguous || slot.names.len() != 1
    {
        return Err(ConversionRefusal::Slot);
    }
    if plan.effective_semantics(slot) == SlotSemantics::COUNT_ONLY {
        // The slot's own descriptor (not a module-ambiguity downgrade)
        // is count-only, and its one attested name is proved irrelevant
        // to object proof: a disposed setup call, not lost history.
        let irrelevant = slot.semantics == SlotSemantics::COUNT_ONLY
            && !plan.slot_is_module_ambiguous(slot.index)
            && crate::kinds::function_id(&slot.names[0])
                .and_then(crate::semantics_objects::journal::endpoint_class)
                == Some(crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant);
        return Err(if irrelevant {
            ConversionRefusal::CountOnlyIrrelevant
        } else {
            ConversionRefusal::Slot
        });
    }
    // Slice D: the tail's descriptor must be the attested slot's
    // descriptor (function ordinal + 1). A validated tail bound to the
    // wrong descriptor is dropped: the base call is unaffected, and no
    // misattributed object fact enters the admission result.
    let object = bound_object_tail(&slot.names[0], evidence.object);
    let permission = match standing {
        CallStanding::Historical(reason) => ReductionPermission::HistoricalOnly(reason),
        CallStanding::Current(coverage) => {
            // Partition granularity: the coverage proves the watched file
            // (slot and object) and the instance set current; functions
            // on other endpoints of the same file share it, while their
            // own descriptor authority comes from the slot proof above.
            let covered = coverage.endpoint();
            if !binding.scope_current()
                || coverage.domain() != evidence.domain
                || coverage.image() != evidence.image
                || covered.file_slot != endpoint.file_slot
                || covered.object != endpoint.object
                || !coverage.instances().contains(&evidence.router)
            {
                return Err(ConversionRefusal::Coverage);
            }
            if barrier.is_some_and(|at| evidence.token <= at) {
                ReductionPermission::HistoricalOnly(InstanceReason::BeforeSemanticBoundary)
            } else {
                ReductionPermission::CurrentContinuity
            }
        }
    };
    // Membership gate (ruling 2026-11-11 clause 2): through a
    // standard-layout-only slot, a mechanism value outside the
    // registered CKM_* registry enters the edge reducer as no
    // mechanism at all, so its number is never published per-edge.
    let mechanism_hidden = evidence.event.capture & p11scope_ebpf_common::capture::MECHANISM_MASK
        == p11scope_ebpf_common::capture::MECHANISM_VALUE
        && crate::mechanism_names::hidden_by_layout(
            plan.is_standard_layout_slot(slot.index),
            evidence.event.mechanism,
        );
    let capture = if mechanism_hidden {
        (evidence.event.capture & !p11scope_ebpf_common::capture::MECHANISM_MASK)
            | p11scope_ebpf_common::capture::MECHANISM_NONE
    } else {
        evidence.event.capture
    };
    let joint_resource = evidence
        .joint_resource
        .filter(|origin| origin.matches_native(evidence.domain));
    Ok(AdmittedInstanceCall {
        key: InstanceKey {
            domain: evidence.domain,
            image: evidence.image,
            router: evidence.router,
            module: module.clone(),
        },
        caller: binding.caller(),
        position: SemanticPosition {
            domain: evidence.domain,
            ordinal: evidence.token,
        },
        facts: SemanticCall {
            function: slot.names[0].clone(),
            rv: evidence.event.rv,
            session: evidence.event.session,
            mechanism: evidence.event.mechanism,
            capture,
            slot_id: evidence.event.slot_id,
            target_function: evidence.event.target_function,
            async_value: evidence.event.async_value,
            flags: evidence.event.flags,
            user_type: evidence.event.user_type,
            authorized: true,
            unambiguous: true,
            count_only: false,
            attributable: true,
            ts_ns: evidence.event.ts_ns,
            duration_ns: evidence.event.duration_ns,
        },
        permission,
        journal_invocation: JournalInvocationIdentity::from_event(&evidence.event),
        collected_origin: evidence.collected_origin,
        object,
        joint_resource,
        plain_s1: None,
        details_lost: None,
        mechanism_hidden,
    })
}

/// Register one exact instance from validated coverage: `router` names one
/// id carried by the coverage itself (re-checked here, never free-chosen).
/// `boundary` inherits the staged barrier ordinal for this scope, if any;
/// `observed_ns` is the batch stamp, non-authority metadata.
pub(crate) fn admit_registration_from_coverage(
    coverage: &LaneCoverage,
    binding: &SemanticCallerBinding,
    subset: &AttestedSubset,
    router: InstanceId,
    observed_ns: u64,
    boundary: Option<u64>,
) -> Result<AdmittedInstance, ConversionRefusal> {
    if coverage.domain() != binding.domain() {
        return Err(ConversionRefusal::Domain);
    }
    if coverage.image() != binding.image() {
        return Err(ConversionRefusal::Custody);
    }
    if !coverage.instances().contains(&router) {
        return Err(ConversionRefusal::Coverage);
    }
    let module = provider_module_for_endpoint(binding, coverage.endpoint())
        .ok_or(ConversionRefusal::Module)?;
    if !binding.scope_current()
        || !subset.proves_provider_module(coverage.endpoint().object, module)
    {
        return Err(ConversionRefusal::Module);
    }
    let boundary = match boundary {
        None => None,
        Some(0) => return Err(ConversionRefusal::Position),
        Some(ordinal) => Some(SemanticPosition {
            domain: coverage.domain(),
            ordinal,
        }),
    };
    Ok(AdmittedInstance {
        key: InstanceKey {
            domain: coverage.domain(),
            image: coverage.image(),
            router,
            module: module.clone(),
        },
        caller: binding.caller(),
        observed_ns,
        boundary,
    })
}

/// Convert one lane negative into the domain loss it proves, if it proves
/// one: a cut barrier becomes the domain loss at its ordinal, while a
/// refused collection is `None` (the finalizer records it through the
/// audited path instead of staging H2 loss).
pub(crate) fn tail_loss_from_negative(
    domain: NativeDomainId,
    negative: &LaneNegative,
) -> Option<Result<InstanceSemanticLoss, ConversionRefusal>> {
    match *negative {
        LaneNegative::CollectionRefused { .. } => None,
        LaneNegative::CutBarrier { ordinal } => {
            if ordinal == 0 {
                return Some(Err(ConversionRefusal::Position));
            }
            Some(Ok(InstanceSemanticLoss {
                scope: InstanceScope::Domain(domain),
                position: Some(SemanticPosition { domain, ordinal }),
                reason: InstanceReason::SemanticLoss,
            }))
        }
    }
}

/// Convert one H0 invalidation into staged losses and exact retirements.
/// Scopes stay as narrow as the proofs allow and widen only within the
/// domain. A superseded partition retires its exact prior ids only when a
/// validated same-batch coverage proves the fresh disjoint partition;
/// otherwise the invalidation is loss, never a silent revival. A missing
/// position (exhaustion) dominates every scope: the domain loss carries no
/// ordinal and persists permanent domain authority refusal.
pub(crate) fn finalize_invalidation(
    scope: &InvalidationScope,
    position: Option<u64>,
    domain: NativeDomainId,
    binding: Option<&SemanticCallerBinding>,
    fresh: &[LaneCoverage],
) -> Result<(Vec<InstanceSemanticLoss>, Vec<InstanceRetirement>), ConversionRefusal> {
    let Some(ordinal) = position else {
        return Ok((
            vec![InstanceSemanticLoss {
                scope: InstanceScope::Domain(domain),
                position: None,
                reason: InstanceReason::AuthorityExhausted,
            }],
            Vec::new(),
        ));
    };
    if ordinal == 0 {
        return Err(ConversionRefusal::Position);
    }
    let at = SemanticPosition { domain, ordinal };
    let loss = |scope: InstanceScope, reason: InstanceReason| InstanceSemanticLoss {
        scope,
        position: Some(at),
        reason,
    };
    let bound = binding.filter(|proof| proof.domain() == domain);
    match scope {
        InvalidationScope::CoverageFailed => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::SemanticLoss,
            )],
            Vec::new(),
        )),
        InvalidationScope::AuthorityExhausted => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::AuthorityExhausted,
            )],
            Vec::new(),
        )),
        InvalidationScope::FaultEra => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::SemanticLoss,
            )],
            Vec::new(),
        )),
        InvalidationScope::Stopped => Ok((
            vec![loss(
                InstanceScope::Domain(domain),
                InstanceReason::CaptureStopped,
            )],
            Vec::new(),
        )),
        InvalidationScope::TaskRetired(cookie) => Ok((
            Vec::new(),
            vec![InstanceRetirement {
                scope: RetirementScope::Task(domain, *cookie),
                position: at,
                reason: InstanceReason::TaskRetired,
            }],
        )),
        InvalidationScope::ImageRetired(image) => Ok((
            vec![loss(
                InstanceScope::Image(domain, *image),
                InstanceReason::ImageRetired,
            )],
            Vec::new(),
        )),
        InvalidationScope::File { image, file_slot } => {
            let module = bound
                .filter(|proof| proof.image() == *image)
                .and_then(|proof| provider_module_for_file(proof, *file_slot));
            let scope = match module {
                Some(module) => InstanceScope::Module(domain, *image, module.clone()),
                None => InstanceScope::Image(domain, *image),
            };
            Ok((vec![loss(scope, InstanceReason::SemanticLoss)], Vec::new()))
        }
        InvalidationScope::InstancesRetired {
            image,
            file_slot,
            ids,
        } => {
            let binding = bound.filter(|proof| proof.image() == *image);
            let module = binding.and_then(|proof| provider_module_for_file(proof, *file_slot));
            let fresh_partition = fresh.iter().any(|coverage| {
                coverage.domain() == domain
                    && coverage.image() == *image
                    && coverage.endpoint().file_slot == *file_slot
                    && module.is_some_and(|module| {
                        binding.is_some_and(|proof| {
                            provider_module_for_endpoint(proof, coverage.endpoint()) == Some(module)
                        })
                    })
                    && !coverage.instances().is_empty()
                    && coverage.instances().iter().all(|id| !ids.contains(id))
            });
            match (module, fresh_partition) {
                (Some(module), true) => {
                    let retirements = ids
                        .iter()
                        .map(|id| InstanceRetirement {
                            scope: RetirementScope::Exact(InstanceKey {
                                domain,
                                image: *image,
                                router: *id,
                                module: module.clone(),
                            }),
                            position: at,
                            reason: InstanceReason::InstanceRetired,
                        })
                        .collect();
                    Ok((Vec::new(), retirements))
                }
                (Some(module), _) => {
                    let losses = ids
                        .iter()
                        .map(|id| {
                            loss(
                                InstanceScope::Exact(InstanceKey {
                                    domain,
                                    image: *image,
                                    router: *id,
                                    module: module.clone(),
                                }),
                                InstanceReason::SemanticLoss,
                            )
                        })
                        .collect();
                    Ok((losses, Vec::new()))
                }
                _ => Ok((
                    vec![loss(
                        InstanceScope::Image(domain, *image),
                        InstanceReason::SemanticLoss,
                    )],
                    Vec::new(),
                )),
            }
        }
    }
}
