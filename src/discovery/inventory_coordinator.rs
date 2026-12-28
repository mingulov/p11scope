//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The I3/I4b inventory coordinator: owns the I4a scan window, drives
//! scan→reconcile→publish, revalidates every prepared candidate at its
//! publication boundary, and commits through the explicit seam.
//!
//! Two lanes share the caller adapter, the caller registry, and the batch
//! boundary:
//!
//! - native: exact image authority through the inventory core — open,
//!   lease, windowed scan, prepare, revalidate-at-commit, publish. Used
//!   when the caller supplies BPF image identity (privileged) or a
//!   scripted guard over owned fixtures (tests).
//! - scan: unprivileged catalog collection with pidfd/start-time
//!   incarnations. Exact-image authority is unavailable here, so every
//!   record reads `scan_pinned` and the gaps say why.
//!
//! I3/I4 mapping: the coordinator owns the I4a window (`begin_window`
//! per scan, monotonically increasing IDs, lease held across the scan);
//! preparation never implies publication (`commit` revalidates after any
//! gap since preparation); the I4b batch is `commit_batch`, which runs
//! the engine tail and the registry publish as one synchronous step, so
//! inventory facts publish through the same batch boundary the Phase 2
//! ordering test pins.

use super::inventory::image_guard::{FreshImageGuard, ImageAcquisition};
use super::inventory::{
    ExecProof, ImageCheck, ImageGuard, InventoryCommit, InventoryDiscoveryConfig,
    InventoryOwnerLimits, PreflightedReconciliation, RefreshCause, ScanLease, ScanReceipt,
};
use super::*;
#[cfg(test)]
use crate::attach::capture::ScopeIncarnation;
use crate::attach::capture::{
    BindingObservation, CallerCountUpdate, CallerImageObservation, CaptureScopeCoverage,
    CookieQuery, DiscoveryBatch, DomainCookie, ExtendReceipt, LifecycleLoss, NativeDomainId,
    ReadWindow, ScopeCustody, WitnessBatch, WitnessRow,
};
use crate::capacity::InventoryBudget;
use crate::discovery::caller_registry::DEFAULT_MAX_CALLERS;
#[cfg(test)]
use crate::discovery::caller_registry::DEFAULT_MAX_GAPS;
use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
use crate::discovery::caller_registry::{
    AdmissionState, AdmitFailure, BudgetRefusal, CallerAdapter, CallerEvent, CallerId,
    CallerLifecycle, CallerRegistry, CountPublication, CoverageNote, DepartedIdentity,
    EarlierCalls, EdgeFoldFacts, EdgeRecord, ExeIdentity, ExeResolution, ImageAuthority,
    MappingEvidence, MappingState, ModuleId, ModuleInfo, ModuleKey, PendingCountOutcome,
    PendingRejection, ProcessSource, RegistryGap, RegistryLimits, ScopedOwnerProof,
    TERMINAL_GAP_RESERVE, UnboundExe, UnboundImage, UnknownReason, UseCoverage,
};
pub(crate) use crate::discovery::caller_registry::{JointFrameEvidence, RegistryJointPhase};
use crate::discovery::inventory_attach_set::{
    AbsorbOutcome, AttachModuleKey, AttachObjectId, AttachVerdict, DecisionLog, ENDPOINT_RESOURCE,
    EndpointId, InventoryAttachSet, MEMBERSHIP_RESOURCE, ModuleMembers, TargetDelta,
};
use crate::discovery::native_binding::{
    BinderLimits, Binding, BoundImage, CallerLookup, CurrentBindingCheck, CurrentBindingRequest,
    CurrentBindingSighting, Decision, ExecTransition, ExitWitnessValidator,
    HOLDER_SCAN_UNITS_PER_VISIT, HolderScan, LiveCaller, NativeBinder, NativeIdentity,
    RESIGHT_VISITS_PER_PASS, RetainedCaller, UnboundReason,
};
use crate::discovery::scan::{
    INVENTORY_WINDOW_IO_BYTES, InventoryDiscoveryLimits, InventoryRetainedLimits,
    InventoryWindowLimits, WindowId,
};
use crate::discovery::sweep_attribution::AttributionLoss;
use crate::discovery::unbound_exe::{ExeResolver, ProcReads, ScanLearned};
use crate::inspect_system::inventory_cgroup::{
    CgroupAdmissionPermit, CgroupCollectRequest, CgroupCollection,
    OPERATOR_STOP_PARTIAL_SCAN_GAP_SUBJECT, ScopedCollectionOutcome, SharedCollectionWork,
};
use crate::inventory_diagnostics::{
    Decision as DiagnosticDecision, DiagnosticConfig, DiagnosticKind, DiagnosticOutcome,
    DiagnosticReason, DiagnosticRecord, Eligibility, FinishedDiagnostics, InitError, NativePairKey,
    ReadOrigin, Recorder,
};
use crate::inventory_semantics::{AttestedSemanticLane, AttestedSubset, SemanticBatch};
use crate::process::PidPin;
use p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
use p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT_MAPPINGS;
use p11scope_ebpf_common::inventory_callers::CallerEvidence;
use scopekit_cgroup::walk::{CgroupWalkLimits, CgroupWalkState, CollectionControl};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "inventory_count_eligibility.rs"]
mod count_eligibility;
use count_eligibility::{
    CountOwnership, CurrentCandidates, OwnershipEpoch, OwnershipScan, ReceiptDisposition,
    ReceiptView, ReceiptWork, RecoveryWorkBudget, RevocationCause,
};

#[path = "inventory_coordinator/leader_exit.rs"]
mod leader_exit;
#[path = "inventory_coordinator/looked_rows.rs"]
mod looked_rows;
#[path = "inventory_coordinator/metadata.rs"]
mod metadata;
#[path = "inventory_coordinator/semantics.rs"]
pub(crate) mod semantics;

#[path = "inventory_coordinator/admission.rs"]
pub(crate) mod admission;
#[path = "inventory_coordinator/catalog.rs"]
mod catalog;
#[path = "inventory_coordinator/cgroup_pass.rs"]
mod cgroup_pass;
#[path = "inventory_coordinator/counts.rs"]
mod counts;
#[path = "inventory_coordinator/coverage.rs"]
mod coverage;
#[path = "inventory_coordinator/diagnostics.rs"]
mod diagnostics;
#[path = "inventory_coordinator/exec_stash.rs"]
mod exec_stash;
#[path = "inventory_coordinator/finish_drain.rs"]
mod finish_drain;
#[path = "inventory_coordinator/fold.rs"]
mod fold;
#[path = "inventory_coordinator/info.rs"]
mod info;
#[path = "inventory_coordinator/joint_publication.rs"]
mod joint_publication;
#[path = "inventory_coordinator/memory_line.rs"]
mod memory_line;
#[path = "inventory_coordinator/native_owner.rs"]
mod native_owner;
#[path = "inventory_coordinator/native_witness.rs"]
mod native_witness;
#[path = "inventory_coordinator/newcomers.rs"]
mod newcomers;
#[path = "inventory_coordinator/prearm_watch.rs"]
mod prearm_watch;
#[path = "inventory_coordinator/programs.rs"]
mod programs;
#[path = "inventory_coordinator/publication.rs"]
mod publication;
#[path = "inventory_coordinator/scan_mint.rs"]
mod scan_mint;
#[path = "inventory_coordinator/scan_pass.rs"]
mod scan_pass;
#[path = "inventory_coordinator/setup.rs"]
mod setup;
#[path = "inventory_coordinator/staged_disposal.rs"]
mod staged_disposal;
#[path = "inventory_coordinator/stop.rs"]
mod stop;
#[path = "inventory_coordinator/successor.rs"]
mod successor;

#[cfg(test)]
pub(crate) use self::admission::*;
use self::catalog::*;
pub(crate) use self::cgroup_pass::*;
use self::counts::*;
pub(crate) use self::coverage::*;
pub(crate) use self::diagnostics::*;
use self::exec_stash::*;
#[cfg(test)]
pub(crate) use self::fold::*;
pub(crate) use self::joint_publication::*;
use self::leader_exit::*;
pub(crate) use self::native_owner::*;
pub(crate) use self::native_witness::*;
pub(crate) use self::newcomers::*;
pub(crate) use self::prearm_watch::*;
use self::programs::DepartedExe;
pub(crate) use self::publication::*;
pub(crate) use self::scan_pass::*;
#[cfg(test)]
use self::setup::*;
pub(crate) use self::staged_disposal::*;

/// Entries that one pass looks at to make room, so that it does not stall.
const PAIR_PRUNE_SWEEP: usize = 4_096;

/// The coordinator: an Inventory-policy engine, the caller adapter, and
/// the caller registry behind one batch boundary, plus the attach set the
/// catalog's Inventory lowering feeds every pass.
pub(crate) struct InventoryCoordinator<Source: ProcessSource> {
    engine: Engine,
    finish_drain: finish_drain::FinishDrain,
    memory_line: memory_line::MemoryLine,
    joint_commit: semantics::JointCommit,
    joint_disclosure: joint_publication::JointDisclosure,
    joint_births: semantics::JointBirths,
    scan_mint: scan_mint::ScanMint,
    /// Explicit count inputs enter the catalog's one plan before admission.
    count_manifests: Vec<PathBuf>,
    info: info::InfoLane,
    prearm_watch: prearm_watch::PrearmWatch,
    pairs: counts::PairCounts,
    adapter: CallerAdapter<Source>,
    registry: CallerRegistry,
    /// Which process belongs to which provider: the admission owner.
    admission: admission::Admission,
    attach_set: InventoryAttachSet,
    scan_pass: scan_pass::ScanPass,
    looked_rows: looked_rows::LookedRows,
    coverage: coverage::CoverageState,
    deferral: coverage::DeferralFolds,
    /// The native witness binder (Task 6 C4): every native row enters
    /// through `stage_native`.
    binder: NativeBinder,
    /// Accepted semantic caller bindings (H3 Task 3): one stable custody
    /// Arc per accepted caller, owned by the coordinator semantic child.
    semantic_bindings: semantics::SemanticBindingSet,
    /// Every H0-position-bearing finalizer field belongs to one Session.
    /// A different live lane cannot consume, overwrite or acknowledge it.
    semantic_finalizer: Option<semantics::SessionFinalizerState>,
    /// The capture's joint owner: the one journal adapter (with its
    /// move-only reservation ledger) plus the one object model (with its
    /// retained history). Every ledger-bearing publication below borrows
    /// the adapter's ledger. Parked/active transfer moves the whole
    /// owner by value.
    /// Deviation record (F3): the progress note says "Session-owned
    /// adapter", but the owner lives here because commit_batch_inner
    /// has no Session handle (precedents: CallerAdapter, the binder,
    /// the semantic finalizer). The parked/active transfer design must
    /// define owner replace/reset semantics; no transfer runs here.
    joint_capture: crate::semantics_objects::journal::joint_driver::JointCaptureOwner,
    joint_audit: semantics::JointAuditCounts,
    birth_reoffer: semantics::BirthReofferState,
    /// Consecutive-pass Births loss-window tracker (r17): every
    /// unattributed stretch lands timestamped typed rows (cadence +
    /// flush), never coalesced repeats alone.
    joint_loss_window: semantics::JointLossWindow,
    /// Optional hints retain only their own identity-qualified source state.
    /// They do not supply Inventory, H0 or Detailed admission authority.
    caller_metadata: Option<crate::caller_metadata::runtime::job::MetadataLane>,
    joint_domain: semantics::JointDomains,
    semantic_tail: semantics::SemanticTail,
    exec_stash: exec_stash::ExecStash,
    /// The program each process ran, for calls it made before it ended.
    programs: programs::Programs,
    pruned_pairs: counts::PrunedPairs,
    folded_pairs: counts::FoldedPairs,
    placement: counts::CountPlacement,
    recovery: counts::PairRecoveries,
    #[cfg(test)]
    fold_edges: fold::FoldEdgeVisits,
    fold: fold::CallerFold,
    native_owners: native_owner::NativeOwners,
    successor: successor::ExecSuccessors<Source::Pin>,
    leader_exit: leader_exit::LeaderExits<Source::Pin>,
    native_witness: native_witness::NativeWitness,
    stop: stop::StopState,
    read_programs: newcomers::ReadPrograms,
    cgroup_pass: cgroup_pass::CgroupPass,
    diag: diagnostics::DiagnosticsState,
    #[cfg(test)]
    join_refusals: join_refusals::JoinRefusals,
}

#[cfg(test)]
#[path = "inventory_coordinator/join_refusals.rs"]
mod join_refusals;
#[cfg(test)]
pub(crate) use join_refusals::JoinRefusalPose;

#[cfg(test)]
#[path = "inventory_coordinator/scoped_commit_gate_test.rs"]
pub(crate) mod scoped_commit_gate_test;
#[cfg(test)]
#[path = "inventory_coordinator/step_trace_test.rs"]
pub(crate) mod step_trace_test;

#[cfg(test)]
#[path = "inventory_coordinator/holder_scan_state_tests.rs"]
mod holder_scan_state_tests;

#[cfg(test)]
#[path = "inventory_coordinator/split_withheld_growth_tests.rs"]
mod split_withheld_growth_tests;

#[cfg(test)]
#[path = "inventory_coordinator/scan_generation_proof_tests.rs"]
mod scan_generation_proof_tests;

#[cfg(test)]
#[path = "inventory_coordinator/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "demotion_retirement_tests.rs"]
mod demotion_retirement_tests;

#[cfg(test)]
#[path = "info_evidence_tests.rs"]
mod info_evidence_tests;

#[cfg(test)]
#[path = "cgroup_native_owner_tests.rs"]
mod cgroup_native_owner_tests;

#[cfg(test)]
#[path = "inventory_diagnostics_tests.rs"]
mod inventory_diagnostics_tests;

#[cfg(test)]
pub(crate) use inventory_diagnostics_tests::{
    G21CountDiagnosticFixture, genuine_g21_count_diagnostics,
};

#[cfg(test)]
#[path = "inventory_coordinator/tests/count_full_tests.rs"]
mod count_full_tests;
#[cfg(test)]
#[path = "inventory_coordinator/tests/count_script.rs"]
mod count_script;
#[cfg(test)]
#[path = "inventory_coordinator/tests/count_sum_tests.rs"]
mod count_sum_tests;
#[cfg(test)]
#[path = "inventory_coordinator/tests/first_calls_tests.rs"]
mod first_calls_tests;

#[cfg(test)]
#[path = "inventory_coordinator/continuity_clock_tests.rs"]
mod continuity_clock_tests;

#[cfg(test)]
#[path = "inventory_coordinator/scan_freshness_tests.rs"]
mod scan_freshness_tests;

/// Cross-pass deep-scan skip memory: the coordinator hands the next
/// collection the prior pass's per-pid (generation, maps digest), and
/// withholds priors on every backstop pass so file swaps surface. RED:
/// the memory, backstop gate and catalog digests do not exist yet.
#[cfg(test)]
#[path = "inventory_coordinator/maps_skip_memory_tests.rs"]
mod maps_skip_memory_tests;
#[cfg(test)]
#[path = "inventory_coordinator/unseen_tests.rs"]
mod unseen_tests;
