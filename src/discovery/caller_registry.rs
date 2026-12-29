//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
use crate::process::CustodyCharge;
use crate::process::{
    Life, Look, PidPin, look, number_is_free, process_is_kthread, process_start_time,
    process_stat_pair,
};
pub(crate) mod metadata;

mod adapter_types;
mod aggregates;
mod call_balance;
mod caller_adapter_admit;
mod caller_adapter_lifecycle;
mod caller_identity;
mod capture_start;
mod clock;
mod cold_admission;
mod early_uses;
mod gaps_retirement;
mod limits_mutations;
mod module_records;
mod process_identity;
mod registry_apply;
mod registry_apply_edges;
mod registry_basics;
mod registry_coverage;
mod registry_gaps;
pub(crate) use registry_gaps::CALLS_WITHOUT_ROW_SUBJECT;
#[cfg(test)]
pub(crate) use registry_gaps::UNROUTED_CALLER_SUBJECT;
pub(crate) use registry_gaps::{CALLS_WITHOUT_DETAILS_SUBJECT, CallLoss};
mod registry_intake;
mod registry_publish;
mod registry_records;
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
    /// Every text `entries.observation` can carry; `inventory diff`
    /// reads this list.
    pub(crate) const LABELS: &[&str] = &[
        Self::Observed.label(),
        Self::UnknownNotAdmitted.label(),
        Self::UnknownUnavailable.label(),
        Self::UnknownCountUnavailable.label(),
        Self::UnknownLossy.label(),
    ];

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
    /// The scan limit was reached and nothing was left uncovered: the
    /// good verdict of a pass, not a gap.
    AttributionComplete,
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
    /// Calls whose mechanism number is withheld because it is not in the
    /// list and the table only looks standard. `repeats` counts them.
    MechanismNotShown,
    /// No kernel image identity: the program is told apart by PID, start
    /// time and executable. The counts are read all the same.
    ScanIdentity,
}

impl NoteKind {
    /// The stable public label (`notes[].kind`).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ActivationDeferred => "activation_deferred",
            Self::ActivationUnsettled => "activation_unsettled",
            Self::MemberDemoted => "member_demoted",
            Self::FoldDeferredOversized => "fold_deferred_oversized",
            Self::AttributionComplete => "attribution_complete",
            Self::CoverageSuperseded => "coverage_superseded",
            Self::RefreshInterestsShed => "refresh_interests_shed",
            Self::DemandFallback => "demand_fallback",
            Self::MechanismNotShown => "mechanism_not_shown",
            Self::ScanIdentity => "scan_identity",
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
    records: registry_records::RegistryRecords,
    capture_start: capture_start::CaptureStart,
    retired: RetiredCallers,
    gap_log: registry_gaps::GapLog,
    call_balance: call_balance::CallBalance,
    intake: registry_intake::RegistryIntake,
    publication: registry_publish::RegistryPublication,
    disposal: instance_input::StagedDisposalState,
    coverage: registry_coverage::RegistryCoverage,
    unidentified: registry_unbound::UnidentifiedImages,
    witness: registry_apply_edges::WitnessCounts,
    early_uses: early_uses::EarlyUses,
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
    /// Off by default: the default registry pays one branch per call.
    settlement_latency: SettlementLatency,
    module_init: module_init::ModuleInits,
}

impl CallerRegistry {}

#[cfg(test)]
pub(crate) mod tests;
