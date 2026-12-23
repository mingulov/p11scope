//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Sealed object-journal authority (H8): the private consumer that turns the
//! inactive journal wire into proven model inputs.
//!
//! This child owns the frozen effect-neutral S1 vocabulary, the finite
//! ABANDON reason-to-disposition matrix, the retained-cursor consumer
//! (frontier/audit), endpoint closure, birth witnesses and the sealed
//! prefix H9 consumes. It produces sealed authority, never public object
//! rows: conversion into the existing model lives here, projection stays
//! with H9.
//!
//! The native producer is inactive: no BPF root emits journal records, so
//! every ingest below consumes Session-decoded bytes plus Session-owned
//! audit evidence, never live ring state. Slices land in order: vocabulary
//! and disposition first, then ingest/terminal matching, then frontier and
//! capacity, then closure and bootstrap.
//!
//! Provenance: the internal object-journal bootstrap plan.
//! Privacy: raw handles, words, cuts and keys stay in the model's private
//! newtypes; this module adds no target-memory read, pointer output or
//! capture beyond allowlist v1/v2 and the six approved v3 attributes.

#[path = "journal/joint_audit.rs"]
pub(crate) mod joint_audit;
#[path = "joint_driver.rs"]
pub(crate) mod joint_driver;
pub(in crate::semantics_objects) mod leaves;
#[cfg(test)]
mod native_producer_tests;
mod reservations;
pub(crate) use reservations::LeafBudget;
#[cfg(all(test, p11scope_journal_roots))]
mod root_proof_tests;
mod seal_inputs;
mod seal_replay;

mod adapter;
mod audit;
mod audit_chain;
mod births;
mod claim_store;
mod diagnosis;
mod domains;
mod ingest;
mod rejections;
mod seal;
mod seal_progress;
mod session_pins;
mod settle;
mod staged;
mod stream;
mod taint;
mod thread_order;
mod void_work;

pub(crate) use self::adapter::*;
pub(crate) use self::audit::*;
use self::audit_chain::AuditChain;
pub(crate) use self::births::*;
use self::claim_store::ClaimStore;
use self::diagnosis::Diagnosis;
use self::domains::Domains;
pub(crate) use self::ingest::*;
use self::rejections::Rejections;
pub(crate) use self::seal::*;
use self::seal_progress::SealProgress;
use self::session_pins::SessionPins;
pub(crate) use self::settle::*;
use self::staged::Staged;
use self::stream::Stream;
pub(crate) use self::taint::*;
use self::thread_order::ThreadOrder;
use self::void_work::VoidWork;
use super::{LostOutcome, ObjectHandle, OutputEvidence, SlotScope, recovery_cursor, state};
use seal_inputs::{OpenTable, Tracked};
use seal_replay::ReplayPreparation;
pub(crate) use seal_replay::{SealBatchDelivery, SealReplayPhase, SealReplayStep};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

use super::credit::{Credit, Paid};

use p11scope_ebpf_common::ImageIdentity;
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use p11scope_ebpf_common::capture;
use p11scope_ebpf_common::object_journal::{
    JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, JournalRecord, ValidatedJournalAbandon,
    ValidatedJournalBegin, ValidatedJournalEnd,
};
use p11scope_ebpf_common::object_policy::SafeAttributeKind;

use super::{
    AttrObservation, AttributeList, CallKey, CallToken, CompleteInputPrefix, CompletedFact,
    FieldValue, FindResult, HandleInput, MechanismEvidence, ObjectDomain, ObjectEffect,
    ObjectEffects, ObjectGap, ObjectSemantics, OriginFact, QueryStatus, RefCut, ResultSlot,
    SessionHandle,
};
use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::instance_input::{AdmittedInstanceCall, PlainS1Cause};

#[path = "journal/ledger.rs"]
mod ledger;
pub(in crate::semantics_objects) use ledger::ExistingReservation;
pub(crate) use ledger::{
    LedgerMintCursor, LedgerRefusal, LedgerReleaseCursor, MintStepOutcome, StagedResourceOrigin,
    StagingLedger,
};

#[cfg(test)]
impl CallIdentity {
    /// A scripted identity for cursor unit tests (no wire meaning).
    pub(crate) fn scripted_for_test(word: u64) -> Self {
        Self {
            image: (word, word),
            function: word as u32,
            pid_tgid: word,
            entry_ns: word,
            slot: word as u32,
            slot_id: word,
            flags: word,
            user_type: word as u32,
        }
    }
}

/// Test-only per-claim cost phases for the phase trace (the
/// s1-rate-loss phase-trace approach, kept behind this test-only switch).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestCostPhase {
    Claim,
}

/// One test-only phase-trace sample: the phase and its duration.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestPhaseSample {
    pub(crate) phase: TestCostPhase,
    pub(crate) duration_ns: u64,
}

/// Test-only upper bound on the paid units one production seal advance
/// charges over `rows` staged rows and `keys` keys of its image, from
/// the charge model: one unit per row, at most one per identity (each
/// identity comes from a row), the largest prepaid decision (conversion
/// visits each open row [`SEAL_CONVERT_OPEN_PASSES`] times and each
/// refused row fewer, plus the key list; a taint drain visits each row
/// twice; a doom's live set visits each key twice), plus the one
/// settlement credit. Tests derive poll bounds from this.
#[cfg(test)]
pub(crate) fn seal_advance_units_bound(rows: usize, keys: usize) -> usize {
    let prepay = (rows * SEAL_CONVERT_OPEN_PASSES + keys)
        .max(rows * SEAL_TAINT_PASSES)
        .max(keys * SEAL_DOOM_KEY_PASSES);
    rows + rows + prepay + 1
}

/// Test-only view of one held seal scan.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealScanProgress {
    /// Distinct identities the scan aggregated (its identity-phase
    /// units).
    pub(crate) identities: usize,
    /// Units prepaid toward the decided outcome's own table work.
    pub(crate) prepaid: usize,
    /// Whether every row and identity was examined.
    pub(crate) done: bool,
}

impl JournalAdapter {}

/// Tests-only single-shot birth source: yields its evidence once, then
/// panics — a second take would reuse evidence, the exact failure the
/// take pattern forbids. Tests build one source per seal.
#[cfg(test)]
pub(crate) struct ScriptedBirthSource(Option<SessionBirthEvidence>);

#[cfg(test)]
impl ScriptedBirthSource {
    pub(crate) fn once(evidence: SessionBirthEvidence) -> Self {
        Self(Some(evidence))
    }
}

#[cfg(test)]
impl BirthEvidenceSource for ScriptedBirthSource {
    fn take_birth_evidence(
        &mut self,
        _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
        Ok(self
            .0
            .take()
            .expect("birth evidence is single-shot: one source per seal"))
    }
}

/// Test-only H3 evidence source: yields one scripted disposition, then
/// genesis (the seal then waits for coverage), mirroring the
/// finalizer's take semantics.
#[cfg(test)]
pub(crate) struct ScriptedH3Source(Option<H3DispositionEvidence>);

#[cfg(test)]
impl ScriptedH3Source {
    pub(crate) fn once(evidence: H3DispositionEvidence) -> Self {
        Self(Some(evidence))
    }
}

#[cfg(test)]
impl H3EvidenceSource for ScriptedH3Source {
    fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
        self.0.take().unwrap_or_else(H3DispositionEvidence::genesis)
    }
}

impl JournalAdapter {}

/// Legacy single-domain algorithm driver. It remains only under cfg(test)
/// for existing wire/model controls. Production collection, audit, all-domain
/// delivery and delayed acknowledgement require the owned joint audit frame.
#[cfg(test)]
#[allow(dead_code)] // Legacy algorithm driver; production requires the owned audit frame.
pub(crate) struct JointSealTick<'a, S, F, H> {
    adapter: &'a mut JournalAdapter,
    model: &'a mut ObjectSemantics,
    drain: &'a mut crate::events::EventDrain<S>,
    descriptors:
        &'a [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    fault: &'a F,
    finalizer: &'a mut H,
    attachment: &'a crate::attach::AttachedSemanticSet,
    producers: &'a crate::attach::SessionDrainProducers,
}

#[cfg(test)]
#[allow(dead_code)] // As above.
impl<'a, S, F, H> JointSealTick<'a, S, F, H>
where
    S: crate::events::RecordSource,
    F: FaultEpoch,
    H: H3FinalizerPort,
{
    /// Wire one Session's journal quantum: its adapter, model, retained
    /// drain, frozen descriptors, fault cell, H3 finalizer, sealed
    /// attachment (the closure generation's observed source) and
    /// retained drain producers (the grant's observed source).
    #[allow(clippy::too_many_arguments)] // Every quantum producer is injected, none supplied.
    pub(crate) fn wire(
        adapter: &'a mut JournalAdapter,
        model: &'a mut ObjectSemantics,
        drain: &'a mut crate::events::EventDrain<S>,
        descriptors: &'a [p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
                MAX_DESCRIPTORS as usize],
        fault: &'a F,
        finalizer: &'a mut H,
        attachment: &'a crate::attach::AttachedSemanticSet,
        producers: &'a crate::attach::SessionDrainProducers,
    ) -> Self {
        Self {
            adapter,
            model,
            drain,
            descriptors,
            fault,
            finalizer,
            attachment,
            producers,
        }
    }

    /// One joint quantum: install the observed closure, mint and bind
    /// the Session drain grant, collect, take, audit, seal (pulling
    /// one fresh birth observation), then forward the seal's void
    /// report (if any) to the finalizer before returning. The closure
    /// generation is observed from the sealed attachment for both the
    /// install and the audit — never supplied. `admitted` is the
    /// Session loop's H3-admitted call for this quantum: the grant
    /// mints from the retained producers plus this admission, so a
    /// foreign admission refuses the quantum before anything is
    /// collected. `h0_allocated_below` is H0's post-quantum allocation
    /// counter (production; tests pass the joint-quantum fiction 0).
    pub(crate) fn tick(
        &mut self,
        quantum: Option<usize>,
        h0_allocated_below: u64,
        bootstrap: &BootstrapReceipt,
        admitted: &AdmittedInstanceCall,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let observed = self.attachment.generation();
        let _ = self
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(self.attachment));
        // The joint-tick mint: the grant mints from the Session's
        // retained producers plus this quantum's admission, and binds
        // before the first collection. A foreign admission, an
        // unattested domain, or a conflicting rebind refuses the
        // quantum here — one Session's history never collects, let
        // alone seals, under another's key.
        let grant = match SessionDrainGrant::observe(self.producers, admitted) {
            Ok(grant) => grant,
            Err(_) => return Err(self.adapter.failure(JournalGap::DrainMismatch)),
        };
        if self.adapter.bind_session_drain(&grant).is_err() {
            return Err(self.adapter.failure(JournalGap::DrainMismatch));
        }
        let collection = self.adapter.collect_from_drain(
            self.drain,
            self.descriptors,
            quantum,
            self.fault,
            h0_allocated_below,
        );
        self.seal_collection(collection, observed, bootstrap, births)
    }

    /// Seal the SAME previously collected quantum after genuine H0/H3
    /// disposition. This path never polls EVENTS, accepts no scalar H0
    /// watermark and leaves a pending/foreign quantum owned by the caller.
    pub(crate) fn tick_collected(
        &mut self,
        retained: &mut Option<joint_driver::RawJointQuantum>,
        bootstrap: &BootstrapReceipt,
        admitted: &AdmittedInstanceCall,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let Some(raw) = retained.as_ref() else {
            return Err(self.adapter.failure(JournalGap::BoundNotReady));
        };
        if let Err(refusal) = raw.ready_for_ingest(self.adapter, self.producers) {
            let gap = if refusal == joint_driver::RawQuantumRefusal::H0Undelivered {
                JournalGap::H3Pending
            } else {
                JournalGap::DrainMismatch
            };
            return Err(self.adapter.failure(gap));
        }
        let grant = SessionDrainGrant::observe(self.producers, admitted)
            .map_err(|_| self.adapter.failure(JournalGap::DrainMismatch))?;
        self.adapter
            .bind_session_drain(&grant)
            .map_err(|_| self.adapter.failure(JournalGap::DrainMismatch))?;
        let observed = self.attachment.generation();
        let _ = self
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(self.attachment));
        let raw = retained.take().expect("checked retained quantum");
        let collection = match raw.ingest(self.adapter, self.producers, &grant) {
            Ok(collection) => collection,
            Err((raw, _)) => {
                *retained = Some(raw);
                return Err(self.adapter.failure(JournalGap::DrainMismatch));
            }
        };
        self.seal_collection(collection.into_collection(), observed, bootstrap, births)
    }

    fn seal_collection(
        &mut self,
        collection: JournalCollection,
        observed: u64,
        bootstrap: &BootstrapReceipt,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let audit = JournalAuditReceipt::collect(&collection, self.finalizer, observed);
        let frontier = self.adapter.consumed_frontier();
        let outcome = self
            .adapter
            .seal(self.model, &audit, bootstrap, frontier, births, self.fault);
        if let Err(failure) = &outcome
            && let Some(voided) = failure.h3_voided
        {
            self.finalizer.acknowledge_h3_void(H3VoidAcknowledgement {
                producers: self.producers.clone(),
                voided_below: voided,
            });
        }
        outcome
    }
}

#[cfg(test)]
pub(crate) mod tests;
