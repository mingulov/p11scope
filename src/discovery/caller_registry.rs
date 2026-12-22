//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller incarnations and the module/caller usage registry (inventory).
//!
//! The adapter turns OS process identity into inventory-grade caller
//! records: a stable capture-local caller ID per incarnation, where an
//! incarnation is one (pid, start-time) generation running one executable
//! image. Identity is pidfd-pinned with a `/proc` start-time fallback
//! (the `PidPin` authority); PID reuse and exec retire the old incarnation
//! and mint a new ID, so two incarnations never merge. Usage evidence is
//! retained after caller exit or module unload: retirement freezes counts,
//! it never deletes them.
//!
//! The registry keys edges by (caller incarnation, module instance) with
//! bounded cumulative entry counts (saturating, with an explicit flag),
//! first/last-seen timestamps on the capture clock, and per-endpoint
//! lifecycle. Mapping evidence and observed entries are separate columns:
//! a mapped-but-quiet caller is never reported as active. Mutations stage
//! behind a publication revision and become visible only at `publish`, so
//! inventory facts cross the same batch boundary as discovery facts.

pub(crate) mod instance_input;
pub(crate) mod module_init;

use instance_input::{
    AdmittedInstance, AdmittedInstanceCall, InstanceRetirement, InstanceSemanticLoss,
    RegistryInstanceId,
};

use crate::attach::capture::{DomainCookie, NativeDomainId};
use crate::discovery::engine::inventory_coordinator::admission::{Admitted, ProvenAbsent};
use crate::discovery::native_binding::{BindingCensus, BoundImage, UnboundReason};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::SegmentPolicy;
use crate::process::CustodyCharge;
use crate::process::{
    PidPin, generation_dead, leader_stat_live, process_is_kthread, process_is_zombie,
    process_proven_exited, process_start_time, process_stat_pair,
};
use scopekit_hostenv::lease::ReservationOwner;
pub(crate) mod metadata;

mod adapter_types;
mod aggregates;
mod caller_adapter_admit;
mod caller_adapter_lifecycle;
mod caller_identity;
mod clock;
mod cold_admission;
mod gaps_retirement;
mod limits_mutations;
mod module_records;
mod process_identity;
mod registry_apply;
mod registry_apply_edges;
mod registry_basics;
mod registry_coverage;
mod registry_gaps;
mod registry_intake;
mod registry_publish;
mod registry_unbound;
mod registry_views;
mod unbound_images;
mod unbound_records;

use crate::semantics_edge::resources::{SemanticResourceRefusal, SemanticResourceReserver};
use crate::semantics_edge::{
    EdgeSemantics, MAX_EDGE_MECHANISMS, MAX_EDGE_PROVENANCE_FUNCTIONS, MAX_EDGE_PROVENANCE_RETURNS,
    SEMANTIC_OBSERVED, SemanticCall,
};
use crate::semantics_objects::journal::ConsumptionOrdinal;
use crate::semantics_objects::journal::joint_audit::{DisposedJointQuantum, IngestedJointQuantum};
use crate::semantics_objects::journal::joint_driver::{
    JointCaptureOwner, RawJointQuantum, RawQuantumIdentity,
};
use anyhow::{Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher as _;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) use self::adapter_types::*;
pub(crate) use self::aggregates::*;
pub(crate) use self::caller_identity::*;
pub(crate) use self::clock::*;
pub(crate) use self::cold_admission::*;
pub(crate) use self::gaps_retirement::*;
pub(crate) use self::limits_mutations::*;
pub(crate) use self::module_records::*;
pub(crate) use self::process_identity::*;
pub(crate) use self::unbound_images::*;
pub(crate) use self::unbound_records::*;

impl<Source: ProcessSource> CallerAdapter<Source> {}

/// What the edge's entry columns mean. Counts are cumulative observed
/// entries only; anything else reads as unknown, never zero-as-fact.
/// Derived from the edge's [`UseCoverage`]: a zero reads `observed`
/// only under `WatchedNoUse` or a loss-free `Counted` feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryObservation {
    Observed,
    UnknownNotAdmitted,
    UnknownUnavailable,
    /// Use was witnessed, but no feed counts this edge's entries.
    UnknownCountUnavailable,
    /// A counting feed covers the edge, but it lost records: a zero is
    /// not a fact.
    UnknownLossy,
}

impl EntryObservation {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::UnknownNotAdmitted => "unknown (not admitted)",
            Self::UnknownUnavailable => "unknown (usage observation unavailable)",
            Self::UnknownCountUnavailable => "unknown (count unavailable; use witnessed)",
            Self::UnknownLossy => "unknown (usage observation lossy)",
        }
    }
}

pub(crate) use p11scope_model::UnknownReason;

/// Reason code for a witness bound to a caller incarnation whose edge to
/// the module is not known (no mapping note reached it).
pub(crate) const NO_MAPPING_EDGE: &str = "no_mapping_edge";

/// Why a retained row records no loss: the typed non-loss classes. A
/// row in one of these classes renders under `notes`, never under
/// `gaps`, and never counts toward a PARTIAL verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum NoteKind {
    /// A scoped native activation the one-commit-per-transaction gate
    /// deferred, after which the same caller incarnation committed its
    /// native owner: a delay, nothing missed.
    ActivationDeferred,
    /// A scoped native activation refused for want of a settled
    /// expected image, after which the same caller incarnation
    /// committed its native owner: a delay, nothing missed.
    ActivationUnsettled,
    /// A member demoted behind newcomers after repeated budget stops:
    /// scheduling only (the budget stops keep their own loss rows).
    MemberDemoted,
    /// A departed caller too costly to fold in one window stays in
    /// inventory, unfolded, with its evidence kept.
    FoldDeferredOversized,
    /// A coverage verdict a later pass superseded: an "attribution
    /// complete" row standing beside a later capped-loss row would
    /// falsely claim final completeness, so the earlier row renders
    /// as a note (history kept, verdict withdrawn).
    CoverageSuperseded,
    /// Take-requested refresh interests shed as stale, moved or
    /// custody-lost: the queue dropped them, nothing refused them,
    /// and no call was lost.
    RefreshInterestsShed,
    /// Demand-admission overflow/fallback counts: sources the demand
    /// queue could not take, or handed back to the pass path, in one
    /// Binding. A delay, nothing missed: the pass binds them through
    /// the ordinary rotation.
    DemandFallback,
}

impl NoteKind {
    /// The stable public label (`notes[].kind`).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ActivationDeferred => "activation_deferred",
            Self::ActivationUnsettled => "activation_unsettled",
            Self::MemberDemoted => "member_demoted",
            Self::FoldDeferredOversized => "fold_deferred_oversized",
            Self::CoverageSuperseded => "coverage_superseded",
            Self::RefreshInterestsShed => "refresh_interests_shed",
            Self::DemandFallback => "demand_fallback",
        }
    }
}

/// What every edge's semantic column reads while capture stays
/// withheld (S-track): unknown, never an invented state.
pub(crate) const SEMANTIC_UNKNOWN: &str = "unknown (semantic capture withheld)";

/// Staged physical and semantic inputs share one publication revision.
pub(crate) struct CallerRegistry {
    semantic_resources: crate::semantics_edge::resources::SemanticResourcePool,
    instance_state: instance_input::InstanceState,
    limits: RegistryLimits,
    next_module: u32,
    callers: BTreeSet<CallerId>,
    modules: BTreeMap<ModuleId, ModuleRecord>,
    modules_by_key: BTreeMap<ModuleKey, ModuleId>,
    edges: BTreeMap<(CallerId, ModuleId), EdgeRecord>,
    endpoints_total: usize,
    callers_refused: u64,
    /// Late mapping evidence refused because its caller incarnation
    /// retired, even after its exact range tombstone took over from the
    /// per-caller entry (monotonic, saturating).
    retired_mapping_refusals: u64,
    modules_refused: u64,
    edges_refused: u64,
    endpoints_refused: u64,
    retired: RetiredCallers,
    gap_log: registry_gaps::GapLog,
    intake: registry_intake::RegistryIntake,
    publication: registry_publish::RegistryPublication,
    disposal: instance_input::StagedDisposalState,
    coverage: registry_coverage::RegistryCoverage,
    unidentified: registry_unbound::UnidentifiedImages,
    witness: registry_apply_edges::WitnessCounts,
    folded: registry_views::FoldedGlobals,
    semantic_budget: registry_coverage::SemanticBudget,
    grants: instance_input::JointGrants,
    joint_reduce: instance_input::JointReduceState,
    /// Test-only registry visit meter: rows examined by
    /// registry-map iterations (grants, queues, staging, gaps,
    /// aggregates) on any path. Short-circuit scans bump the
    /// collection length (an upper bound); the visit twins
    /// (`jut_meter`) pose full walks so the bound reads exact.
    /// Never authority; production builds compile it out.
    #[cfg(test)]
    test_registry_visits: std::cell::Cell<usize>,
    joint_feed: instance_input::JointFeedState,
    /// Capture-lifetime accounting latch, set by a true Joint
    /// registration. Independent of object publication authority:
    /// ordered fallback can create opens before any seal arrives.
    joint_accounting: bool,
    /// Calls shed unrouted after S1 proved a caller other than
    /// every bound one: counted as foreign not-attributed beside
    /// the bound callers' key-operation rows.
    foreign_unrouted_calls: u64,
    /// Diagnostic settlement-latency histogram (`None` unless the
    /// diagnostic toggle enables it): per-applied-call
    /// ENTRY-to-application delay. Boxed and absent by default, so
    /// the default registry pays one branch per applied call.
    settlement_latency: Option<Box<SettlementLatencyHist>>,
    /// Per-module observed `C_Initialize` returns since the semantic
    /// lane sealed, sparse: only modules with a tapped return hold an
    /// entry, so the table never exceeds the admitted module count.
    module_init: BTreeMap<ModuleId, module_init::ModuleInitRollup>,
    /// Latched when the run's semantic lane seals: taps and the
    /// honest absence wording exist only past the seal.
    semantic_sealed: bool,
}

impl CallerRegistry {}

#[cfg(test)]
pub(crate) mod tests;
