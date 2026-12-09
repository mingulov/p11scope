//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Initial and incremental provider discovery ownership.

use crate::attach::counter_banks::{
    BankPublication, BankRefusal, BankShapeCause, COUNTER_ENDPOINT_CEILING_RESOURCE, CounterSpec,
    check_counter_endpoints_fit,
};
#[cfg(feature = "h6-reexec-diagnostic")]
use crate::attach::reexec_diagnostic::{Outcome as DiagnosticOutcome, Phase as DiagnosticPhase};
use crate::attach::{
    BackendSelection, CapturePolicy, CollectedFinishQ, CollectedRetirementState,
    CollectedRetirementTicket, CounterSnapshot, DeferralProgress, DetachOutcome,
    DynamicExportIdentity, DynamicLoaderAttachFailure, OwnedPauseGeneration, ProducedSnapshot,
    ReplacementOutcome, RetainedInputMeasure, RetainedRetirementInput, RetirementPoll,
    RetirementProgress, RetirementTicket, Scope, Session,
};
use crate::capacity::CounterBudget;
use crate::cli::CaptureArgs;
use crate::discovery::attribution;
use crate::discovery::elf_needed;
use crate::discovery::handle_table::{DeferredReason, Filing, HandleTable};
use crate::discovery::hooks::{HookAbi, HookRegistry};
use crate::discovery::identity::{
    ClaimAuthority, ConservativePinSelection, ExaminedObject, GraphStep, InstalledModulesBacking,
    InstalledPinsBacking, KernelSelfMappingProbe, ManifestPinError, ManifestPinning,
    ManifestStaleReason, NoteRepresentation, Pin, PinnedConservativeCursor, PinnedObjectId,
    PinnedObjects, PinnedTimingKey, PrearmPinnedInput, ReconciledModule, RetainedScannedInputs,
    RetiredFileHandoff, ScannedInputMeasure, ScannedRebindCursor, SelfMappingProbe,
    StaleManifestObject, WaitCause, bind_scanned_modules, bind_scanned_modules_strict,
    bind_scanned_modules_strict_gated, canonicalize_scanned_overlays, open_view_executable_cached,
    open_view_rooted_object_cached, opened_file_matches_maps,
    pin_manifest_objects_deferred_in_views_with_budget_and_filing,
    pin_manifest_objects_deferred_in_views_with_prior_and_filing, pin_of,
    pin_prearm_objects_in_views_with_budget_and_filing, pin_scanned_view_objects_with_filing,
    pin_scanned_view_objects_with_table, preexec_object_key, retained_object_key_cached,
    self_mapped_fallback_detailed, self_mapped_fallback_key, target_paths_equal,
};
use crate::discovery::loader::{LoaderContextId, LoaderContextSpec, LoaderRegistry};
use crate::discovery::loader_outcome::{
    AuthorityMismatch, AuthorityOutcome, LoaderHelper, LoaderStep, LoaderStepError,
    PerProcessGapReason, classify_loader_step_error,
};
use crate::discovery::noise::DiscoveryNoiseAggregator;
use crate::discovery::refresh_queue::{
    RefreshIntake, RefreshQueue, RefreshRequest, RetirementProof, classify_retirement,
};
use crate::discovery::scan::{
    CaptureWorkBudget, LoaderElfFacts, LoaderFactsKey, MapsReadBuffers, MapsReadLimits,
    NO_TABLE_FOUND_MARKER, ObjectExports, ScanLimits, ScanOutcome, ScanRequest, ScannedEntry,
    ScannedInterface, ScannedModule, ScannedTable, Skipped, decode_exact_table,
    decode_observed_words, decoded_table_addresses, exact_legacy_prefix_bytes,
    exact_table_addresses_n, exact_table_bytes, export_agreement, index_maps_or_refuse,
    is_provider_mapping, no_table_found_reason, published_walk, read_elf_snapshot,
    read_maps_or_refuse, read_maps_or_refuse_with_buffers, scan_process_view,
    scan_process_view_examined, scan_process_view_without_memory, scan_skip_truncates,
    table_evidence_score, table_has_only_opaque_interfaces, table_linkage, target_layout,
};
use crate::discovery::scheduler::{
    DiscoveryScheduler, InventoryCadence, MAX_NEWCOMER_ADMISSIONS_PER_TICK, MAX_PENDING_REFRESH,
    MAX_POLLING_RESCANS,
};
use crate::discovery::sweep_shards;
use crate::manifest_input::{read_manifest, selection_surface_usable, validate_structure};
use crate::observer_fatal::ObserverFatal;
use crate::process::{
    self, GenerationProof, OriginalGenerationState, PidPin, ProcessView, ProcessViewId,
    ViewAdmission,
};
use crate::run::OwnedChild;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourcePool, SemanticResourceReserver,
};
use crate::{plan, render};
use anyhow::{Context as _, Result, anyhow, bail};
use p11scope_ebpf_common::instance::{FILE_SLOTS, RECORD_SLOTS};
use p11scope_ebpf_common::{
    CounterMode, DISCOVERY_INTERFACES, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_FUNCTION_LIST_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_RETURN,
    DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS, DISCOVERY_KIND_LOADER,
    DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_NAME_NULL, DISCOVERY_NAME_OTHER,
    DISCOVERY_NAME_UNREADABLE, DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED,
    DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT, DISCOVERY_STATUS_EXIT_MAP_SHARED_MM,
    DISCOVERY_STATUS_LOADER_CONTEXT_INVALID, DISCOVERY_VERSION_NULL, DISCOVERY_VERSION_OTHER,
    DISCOVERY_VERSION_UNREADABLE, DISCOVERY_VERSION_V2_40, DISCOVERY_VERSION_V3_0,
    DISCOVERY_VERSION_V3_1, DISCOVERY_VERSION_V3_2, DiscoveryRecord, export_attach_cookie,
    valid_discovery_record,
};
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot};
use p11scope_manifest::identity::SelfMappedFallback;
#[cfg(test)]
use p11scope_manifest::manifest::WalkOutcome;
use p11scope_manifest::manifest::{
    Acquisition, Manifest, Resolution, SCHEMA, SelectionAcquisition, SelectionAuthority,
    SelectionNameClass, SelectionRequest, SelectionVersionClass, SurfaceSource,
};
use p11scope_manifest::maps::{Device, MapEntry, MapIndex, MappedPath, ObjectKey, Resolved};
use pkcs11_module::{LinuxLayout, read_function_pointer};
use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(test)]
use std::fs::File;
use std::num::NonZeroU64;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "inventory.rs"]
pub(crate) mod inventory;
#[path = "member_stop.rs"]
mod member_stop;
pub(crate) use member_stop::{
    MEMBER_STOP_RESCAN_DELAY, MemberStopIo, process_gone as member_process_gone,
    stopped_member_moved_out,
};
#[path = "inventory_coordinator.rs"]
pub(crate) mod inventory_coordinator;

mod carried;
mod cgroup;
mod finish;
mod getter;
mod graph;
mod initial;
mod leader_exit;
mod learn;
mod loader;
mod owned_watch;
mod pressure;
mod records;
mod refresh;
mod retire;
mod scan_orch;
mod selection;
mod telemetry;
mod tick;
mod trace;
mod views;

use self::carried::*;
use self::initial::*;

use crate::attach::detailed_identity::{
    CgroupAction, ProofSession, SeedId, TraceCandidateBody, TraceIo, TraceProofUnknown,
    TraceServiceProgress, TraceWorkError, VerifiedTraceSeed,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CgroupWorkRefusal {
    BudgetDeferred,
    Refused(TraceProofUnknown),
}
impl From<CgroupWorkRefusal> for TraceWorkError {
    fn from(reason: CgroupWorkRefusal) -> Self {
        match reason {
            CgroupWorkRefusal::BudgetDeferred => Self::Deferred,
            CgroupWorkRefusal::Refused(reason) => Self::Unknown(reason),
        }
    }
}
/// Constructors remain inside this scheduling owner; copies share allowance.
#[derive(Clone, Default)]
pub(crate) struct TraceWorkTicket {
    state: Option<std::sync::Arc<std::sync::Mutex<TraceWorkState>>>,
    cgroup_deadline: Option<u64>,
    cgroup_pending: Option<SeedId>,
}
struct TraceWorkState {
    proof: ProofSession,
    deadline: u64,
    last_clock: u64,
    visits: u32,
    reads: u32,
    health_attempted: bool,
    closed: Option<CgroupWorkRefusal>,
    terminal: bool,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}
impl TraceWorkTicket {
    fn new(
        proof: ProofSession,
        start: u64,
        deadline: u64,
        terminal: bool,
        cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        Self {
            cgroup_deadline: None,
            cgroup_pending: None,
            state: Some(std::sync::Arc::new(std::sync::Mutex::new(TraceWorkState {
                proof,
                deadline,
                last_clock: start,
                visits: 32,
                reads: 32,
                health_attempted: false,
                closed: None,
                terminal,
                cancel,
            }))),
        }
    }
    fn same_allocation(&self, other: &Self) -> bool {
        match (&self.state, &other.state) {
            (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
            _ => false,
        }
    }
    pub(crate) fn check(&self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        if let Some(deadline) = self.cgroup_deadline {
            self.cgroup_check(proof, deadline)?;
            if let Some(id) = self.cgroup_pending {
                proof.cgroup_read_status(id)?;
            }
            return Ok(());
        }
        self.checked(proof, None)
            .map(|_| ())
            .map_err(|_| TraceWorkError::Deferred)
    }
    fn checked(
        &self,
        proof: &ProofSession,
        candidate_deadline: Option<u64>,
    ) -> Result<u64, CgroupWorkRefusal> {
        use CgroupWorkRefusal::{BudgetDeferred, Refused};
        let mut state = self
            .state
            .as_ref()
            .ok_or(Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| Refused(TraceProofUnknown::Unreadable))?;
        if !state.proof.same_allocation(proof) {
            return Err(Refused(TraceProofUnknown::DomainMismatch));
        }
        if state
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        {
            state.closed = Some(Refused(TraceProofUnknown::TargetGone));
        }
        if let Some(reason @ Refused(_)) = state.closed {
            return Err(reason);
        }
        let Some(now) = (if candidate_deadline.is_some() && proof.is_cgroup() {
            proof.cgroup_now()
        } else {
            proof.now()
        }) else {
            state.closed = Some(Refused(TraceProofUnknown::Unreadable));
            return Err(Refused(TraceProofUnknown::Unreadable));
        };
        if now < state.last_clock {
            state.closed = Some(Refused(TraceProofUnknown::Unreadable));
            return Err(Refused(TraceProofUnknown::Unreadable));
        }
        // Even an expired observation constrains the next clock. Otherwise a
        // later regression could keep a budget-closed ticket retryable.
        state.last_clock = now;
        if candidate_deadline.is_some_and(|deadline| now >= deadline) {
            return Err(Refused(TraceProofUnknown::AfterEvent));
        }
        if state.closed.is_some() || now >= state.deadline {
            state.closed = Some(BudgetDeferred);
            return Err(BudgetDeferred);
        }
        Ok(now)
    }
    pub(crate) fn cgroup_check(
        &self,
        proof: &ProofSession,
        candidate_deadline: u64,
    ) -> Result<u64, CgroupWorkRefusal> {
        self.checked(proof, Some(candidate_deadline))
    }
    pub(crate) fn external_read(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        if let Some(deadline) = self.cgroup_deadline {
            return self
                .cgroup_external_read(proof, deadline)
                .map(|_| ())
                .map_err(Into::into);
        }
        self.external_read_checked(proof)
            .map_err(|_| TraceWorkError::Deferred)
    }
    pub(crate) fn cgroup_reader(&self, deadline: u64, pending: Option<SeedId>) -> Self {
        Self {
            state: self.state.clone(),
            cgroup_deadline: Some(deadline),
            cgroup_pending: pending,
        }
    }
    pub(crate) fn cgroup_external_read(
        &mut self,
        proof: &ProofSession,
        deadline: u64,
    ) -> Result<u64, CgroupWorkRefusal> {
        let now = self.cgroup_check(proof, deadline)?;
        if let Some(id) = self.cgroup_pending {
            proof
                .cgroup_read_status(id)
                .map_err(CgroupWorkRefusal::Refused)?;
        }
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.reads == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.reads -= 1;
        Ok(now)
    }
    fn external_read_checked(&mut self, proof: &ProofSession) -> Result<(), CgroupWorkRefusal> {
        self.checked(proof, None)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.reads == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.reads -= 1;
        Ok(())
    }
    pub(crate) fn claim_health(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        self.check(proof)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(TraceWorkError::Deferred)?
            .lock()
            .map_err(|_| TraceWorkError::Deferred)?;
        if state.health_attempted {
            return Err(TraceWorkError::Deferred);
        }
        state.health_attempted = true;
        Ok(())
    }
    fn health_attempted(&self) -> bool {
        self.state
            .as_ref()
            .and_then(|s| s.lock().ok())
            .is_none_or(|s| s.health_attempted)
    }
    fn visit(&mut self, proof: &ProofSession) -> Result<(), TraceWorkError> {
        self.visit_checked(proof)
            .map_err(|_| TraceWorkError::Deferred)
    }
    fn visit_checked(&mut self, proof: &ProofSession) -> Result<(), CgroupWorkRefusal> {
        self.checked(proof, None)?;
        let mut state = self
            .state
            .as_ref()
            .ok_or(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?
            .lock()
            .map_err(|_| CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable))?;
        if state.visits == 0 {
            return Err(CgroupWorkRefusal::BudgetDeferred);
        }
        state.visits -= 1;
        Ok(())
    }
    pub(crate) fn terminal(&self) -> bool {
        self.state
            .as_ref()
            .and_then(|s| s.lock().ok())
            .is_some_and(|s| s.terminal)
    }
    fn close(&self) {
        if let Some(state) = &self.state
            && let Ok(mut state) = state.lock()
        {
            state.closed = Some(CgroupWorkRefusal::Refused(TraceProofUnknown::Unreadable));
        }
    }
    #[cfg(test)]
    pub(crate) fn test_new(proof: ProofSession, start: u64, deadline: u64) -> Self {
        Self::new(proof, start, deadline, false, None)
    }
}
struct TraceCandidate {
    body: TraceCandidateBody,
    position: usize,
}
#[derive(Clone, Copy)]
enum TracePhase {
    Arming,
    Health,
    Settlement,
    Seeding,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogOwner {
    Owned,
    Ambient,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogArmed {
    Armed,
    Unarmed,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewLogKind {
    Allocated,
    Released,
    Evicted,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewLogEntry {
    pub(crate) ordinal: usize,
    pub(crate) kind: ViewLogKind,
    pub(crate) view: ProcessViewId,
    pub(crate) pid: Option<u32>,
    pub(crate) owner: ViewLogOwner,
    pub(crate) armed: ViewLogArmed,
}

/// Test-only per-arm-attempt outcome kind. Unlike `object_skips`
/// (deduped by subject+reason), every occurrence is recorded, so
/// repeated identical failures stay visible to test witnesses. Never
/// in release bytes.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmOutcomeKind {
    Changed,
    Deferred,
    NotArmable,
    OrdinaryFailure,
    GenerationLost,
    Invariant,
}

/// Test-only loader-arm attempt record: one per
/// `arm_loader_or_partial` attempt (gated views return before
/// attempting and record nothing), plus one per lossy gap or
/// canonical-identity failure (which return `Ok`, so the outcome
/// alone would look benign). An attempt may therefore leave two
/// entries; failure counts count failure records, not distinct arms.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArmOutcomeRecord {
    pub(crate) ordinal: usize,
    pub(crate) view: ProcessViewId,
    pub(crate) pid: Option<u32>,
    pub(crate) kind: ArmOutcomeKind,
}

/// One finalized witness proof input (WU-13 P-C phase 2, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WitnessProof {
    pub(crate) verdict: crate::attach::prearm_witness::FileVerdict,
    pub(crate) active_ns: u64,
    /// The scope-start stamp the witness preceded, recorded by the engine
    /// right after `set_scope_start_ns` (§6.2). A later override (run)
    /// fails condition 3.
    pub(crate) scope_start_ns: Option<u64>,
    pub(crate) walk_started_ns: u64,
    pub(crate) fd_dev: u64,
    pub(crate) fd_ino: u64,
    /// The witness fd's open-time pin, for the condition-4 baseline join.
    pub(crate) pin: Pin,
}

/// Test-only one-shot side effect run at authority re-proof entry.
#[cfg(test)]
type AuthorityEnteredEffect = Box<dyn FnOnce(&mut Engine)>;

pub struct Engine {
    return_probe_admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
    plan: plan::AttachPlan,
    pinned: PinnedObjects,
    discovery: render::DiscoveryEvidence,
    /// Host-sized Detailed slot ceiling, computed once at the first
    /// rebuild and reused by every later one: possible CPUs and MemTotal
    /// are boot-constant, and the plan, the loaded STATS map and the
    /// disclosure must agree on one value for the whole capture.
    slot_sizing: Option<crate::capacity::SlotSizing>,
    capture_facts: CaptureFacts,
    views: Vec<ProcessView>,
    trace_seeds: BTreeMap<SeedId, TraceCandidate>,
    trace_by_view: BTreeMap<ProcessViewId, SeedId>,
    trace_owner: Option<ProofSession>,
    trace_active: Option<TraceWorkTicket>,
    /// Inherited frame limit; only with_live_frame activates ordinary deferral.
    trace_frame_deadline_ns: Option<u64>,
    trace_terminal: Option<TraceWorkTicket>,
    trace_phase: TracePhase,
    trace_phase_visits: u32,
    trace_arm_cursor: Option<SeedId>,
    trace_settle_cursor: Option<SeedId>,
    trace_view_cursor: usize,
    trace_provider_views: BTreeMap<ProcessViewId, ViewAdmission>,
    trace_provider_cursor: Option<ProcessViewId>,
    trace_provider_turn: bool,
    trace_needs_health: bool,
    trace_health_seed: Option<SeedId>,
    modules: Vec<ReconciledModule>,
    manifests: Vec<Manifest>,
    manifest_ordinals: Vec<u32>,
    counters: DiscoveryCounters,
    identity_mismatches: usize,
    scan_inputs: BTreeMap<ProcessViewId, ScanInput>,
    manifest_inputs: Vec<ManifestInput>,
    prearm_input: Option<PrearmInput>,
    /// The capture-owned library-handle table: every retained library
    /// fd files here, so the concurrent-handle cap holds by
    /// construction. Engine-thread only: all mutation takes `&mut`.
    handle_table: HandleTable,
    /// Kernel file-open learning: the fanotify drain handle, armed for
    /// system scope only. `None` before arming, when the scope is not
    /// system, or when fanotify is unavailable (then the capture keeps
    /// ordinary discovery and files the unavailable-learning gap).
    file_learner: Option<crate::fanotify::FileLearner>,
    /// Drain-to-engine channel. `None` exactly when no learner runs.
    learned_rx: Option<std::sync::mpsc::Receiver<crate::fanotify::LearnMsg>>,
    /// Staged learned files' loader notes, keyed by the stable pin
    /// identity (never the capture-local object id, which rebuilds
    /// renumber): the render join for `first_loaded_by`. Presence also
    /// enforces the per-capture learned-file cap.
    learned_notes: BTreeMap<ObjectKey, render::FirstLoadedBy>,
    /// Distinct loader pids per unstaged learned identity: the staged
    /// note's opens-before-staging count. Taken at staging; capped.
    learned_load_tally: BTreeMap<(u64, u64), BTreeSet<u32>>,
    /// Learned identities past staging-or-refusal: later `Load`
    /// tallies for these drop (their runs are covered, not missed).
    /// Bounded: past the cap new identities are simply not retained
    /// (a re-staged candidate dedupes by pinned identity instead).
    learned_settled: BTreeSet<(u64, u64)>,
    /// Learned identities the table deferred at least once and not
    /// yet staged-or-refused, each with the maps key its first prove
    /// filed under: their retries requeue without re-proving while
    /// the table stays full, and share a lendable resident row
    /// first. Bounded: an identity enters only beside its requeue
    /// into the bounded `pending_learned` (or settles straight out
    /// past the bound) and leaves at settle.
    learned_waited: BTreeMap<(u64, u64), ObjectKey>,
    /// Learned pin-failure retries per identity: a file-changed pin
    /// (the file was modified mid-identify) requeues for a later tick
    /// instead of filing immediately, so the retry re-proves the
    /// settled file and stages. Bounded like the load tally; past the
    /// cap a failure files at once, past the per-identity retry bound
    /// it files as a persistent loss, and at the end-of-capture flush
    /// it files at once (no later tick exists). Capture exhaustion
    /// never retries (the budget never renews). Entries leave at settle.
    learned_pin_retries: BTreeMap<(u64, u64), u8>,
    /// End-of-capture flush is running: failing learned pins file
    /// immediately instead of requeueing. Set once by the flush;
    /// the engine is discarded after it.
    learned_finalize: bool,
    /// Candidates past the per-tick pin bound: staged first next tick.
    /// Queue entries, not library handles: fanotify event fds stay
    /// outside the table by design (D2) and only file a row once
    /// their staging pin acquires through `DeferredReason::Learned`.
    pending_learned: Vec<crate::fanotify::LearnedCandidate>,
    /// Run-persistent learned tables (E1): transient owned-run scans'
    /// decoded tables and interfaces, unioned by file identity under
    /// the reserved [`Self::RUN_LEARNED_VIEW_ID`] owner. Every live
    /// candidate binds them as scan inputs, so a getter-only
    /// provider (hidden symbols, nothing to pre-arm) attaches its
    /// table functions without waiting for frame admission. Never
    /// retired (no view owns them) and never rescanned; bounded by
    /// the learned-file cap, with loud refusal past it.
    run_learned_modules: Vec<ScannedModule>,
    /// Reserved-owner aliases refused past the 32-entry alias budget.
    /// Test-only: the harvest path names refusals on the diagnostics
    /// channel in product.
    run_learned_alias_refused: u64,
    /// Provider files the fanotify drain staged for attachment.
    learned_staged_files: u64,
    /// Learning loss: queue overflows, lost tails, drain deaths.
    learned_event_loss: u64,
    /// Learned candidates refused by the per-capture file cap.
    learned_cap_skipped: u64,
    /// Owned-run proofs whose files already staged, settled, or refused:
    /// exact (proving-file digest, scan identity) keys. Later proofs
    /// for the same file skip the held-file duplicate/stat before
    /// either check (INV-2: no repeated native calls or closes across
    /// applies) while their tables still harvest. Bounded like
    /// `learned_settled`: past the cap new keys are not retained and
    /// fall back to the stat-then-settled path under the per-apply
    /// stride. The digest (never a store-local numeric id) keys the
    /// file: watch scans mint ids independently, so a numeric leg
    /// would both miss skips (same file, new id) and false-skip
    /// (different file, colliding id). Only hashed proofs consult or
    /// record here; unhashed proofs bypass the set (fail closed).
    owned_learned_staged: BTreeSet<OwnedLearnedKey>,
    /// Test-only: held-file probes (`file_for` reaches) and staging
    /// attempts (proofs passing the per-apply stride gate) performed by
    /// [`Self::learn_owned_proofs`], cumulative per engine.
    #[cfg(test)]
    owned_learn_file_probes_for_test: u64,
    /// Test-only: see `owned_learn_file_probes_for_test`.
    #[cfg(test)]
    owned_learn_stage_attempts_for_test: u64,
    /// Test-only: [`Self::carried_rows_would_drop`] full-scan computations
    /// vs cache hits, cumulative per engine. Repeated quiet checks over
    /// unchanged inputs must hit, not recompute.
    #[cfg(test)]
    carried_drop_computations_for_test: u64,
    /// Test-only: see `carried_drop_computations_for_test`.
    #[cfg(test)]
    carried_drop_cache_hits_for_test: u64,
    /// Test-only: named/held rebuilds skipped because the committed
    /// candidate carried its rows unchanged, cumulative per engine.
    #[cfg(test)]
    held_refresh_skipped_for_test: u64,
    /// Test-only: carrier-only pins reclaimed when their final carrier
    /// retired, cumulative per engine.
    #[cfg(test)]
    carrier_pins_reclaimed_for_test: u64,
    /// Rowless carrier pins that qualified for reclaim but waited
    /// past the per-rebuild cap ([`CARRIED_RETIRE_PER_ASSEMBLY`]).
    /// The next rebuild re-evaluates them first (a pin that regained
    /// rows or a co-owner drops out instead of reclaiming), so
    /// bulk reject/bind losses pace at one stride per rebuild like
    /// normalize drops. Non-empty defeats the quiet fast paths (see
    /// [`Self::carried_rows_would_drop`]), so the rollover always
    /// drains. Memory-only ids; each still pins its file until the
    /// reclaiming rebuild.
    carrier_reclaim_pending: BTreeSet<PinnedObjectId>,
    /// Rotation offset into the owned-run proof list for the next
    /// [`Self::learn_owned_proofs`] apply: each apply starts at
    /// `cursor % proofs.len()` and advances the cursor past the proofs it
    /// attempted, so a persistently unstageable head cannot starve the tail
    /// across applies (bounded rotation over regenerated committed-row
    /// proofs; proofs whose rows cannot regenerate wait in
    /// `owned_learn_deferred` instead).
    owned_learn_cursor: u64,
    /// Paced-out proofs whose rows cannot regenerate, held past
    /// their scan (F4): the watch builds proofs from a transient
    /// scan and removes its entry after the paced call, so without
    /// this a member that exits before the next round takes its
    /// unattempted proofs with it; newcomer proofs queue here too
    /// when their rows may never commit. Each entry holds stable
    /// custody (proving pin plus proving pins), so a later drain
    /// names and stages it under credit without another scan.
    /// Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
    /// proofs refuse loudly with counted loss. Proofs from
    /// committed rows never queue here (their rows regenerate next
    /// apply).
    owned_learn_deferred: VecDeque<DeferredOwnedLearn>,
    /// Test-only: loader namings (`loader_name_for_proving_view` /
    /// pidfd naming) performed by [`Self::learn_owned_proofs`],
    /// cumulative per engine. Producers no longer name; every naming
    /// happens here under a stride credit.
    #[cfg(test)]
    owned_learn_naming_for_test: u64,
    /// Test-only: proof shells built by the producers (apply + watch),
    /// cumulative per engine. Outside owned runs both producers exit
    /// before building anything.
    #[cfg(test)]
    owned_learn_proofs_built_for_test: u64,
    /// Test-only fault injection: fail the held-file duplicate in
    /// [`Self::stage_learned_file`] (descriptor-pressure shape).
    #[cfg(test)]
    fail_learned_stage_clone_for_test: bool,
    /// Test-only fault injection: fail the held-file stat in
    /// [`Self::stage_learned_file`].
    #[cfg(test)]
    fail_learned_stage_stat_for_test: bool,
    /// Fresh tables the per-module merge cap dropped (counted overflow,
    /// never silent). Drops are only possible past 64 distinct tables
    /// for one module, far above any legitimate provider surface.
    merge_tables_dropped: u64,
    /// Fresh live tables the per-module live allowance dropped
    /// (counted overflow with a named live-loss gap, never silent).
    /// Realistic runs never touch it (~1 live table per module).
    merge_live_tables_dropped: u64,
    /// A learned staging, or an owned member's bounded rescan after an
    /// incomplete scan, owes an expedited discovery frame so attach lands
    /// promptly instead of at the next cadence boundary.
    learned_frame_owed: bool,
    /// Unproven owned-tree members for the watch rescan rotation (E1).
    /// Members join at notice and leave once a scan proves a provider
    /// (then the file stages), they exit, or the rescan horizon
    /// passes. Bounded by `OWNED_WATCH_UNPROVEN_CAP`; overflow members
    /// stay for the ordinary frame path with their honest gaps.
    owned_watch_unproven: BTreeMap<u32, OwnedWatchEntry>,
    /// Incomplete scans per owned run member view, for the bounded
    /// prompt rescan (`OWNED_INCOMPLETE_SCAN_RETRIES`). A complete scan
    /// forgets the view; each tick prunes views no longer retained.
    owned_incomplete_scans: BTreeMap<ProcessViewId, (u32, u64)>,
    /// Table-gap scans per owned run member view, for the bounded gap
    /// rescan (the same `OWNED_INCOMPLETE_SCAN_RETRIES` bound, its own
    /// counter). A scan without a gap forgets the view; each tick
    /// prunes views no longer retained. Separate from the incomplete
    /// budget above: gap retries must never spend it, and incomplete
    /// retries must never spend this one.
    owned_table_gap_scans: BTreeMap<ProcessViewId, (u32, u64)>,
    /// Inventory refresh ticks so far: one bounded incomplete-scan retry
    /// is spent per tick, however many rescans the tick runs.
    pub(crate) inventory_tick_serial: u64,
    /// First-seen mono-ns per noticed owned-tree pid, for the rescan
    /// horizon. Pruned by liveness every run (an exit forgets, so a
    /// later pid reuse notices fresh); entries outlive rotation
    /// membership, so an aged-out live member is not re-noticed.
    /// Bounded by live-tree membership. Deliberately separate from
    /// the newcomer arrival marks, which the frames own (the watch
    /// never marks: unpruned marks would risk ledger overflow while
    /// an armed pause holds frames back, and exits already gap
    /// never-admitted members exactly).
    owned_watch_seen: BTreeMap<u32, u64>,
    /// Last mono-ns the owned-tree watch ran: bounds watch work to
    /// two scans per `OWNED_WATCH_SCAN_MIN_NS`. `None` before the
    /// first run.
    owned_watch_last_ns: Option<u64>,
    /// Last pid the owned-tree watch scanned: the fair-rotation
    /// cursor; each run continues after it (wrapping). `None` before
    /// the first scan.
    owned_watch_cursor: Option<u32>,
    /// Per-run wall-time budget for the owned-tree watch, in
    /// nanoseconds: `OWNED_WATCH_RUN_BUDGET_NS` in production. Tests
    /// that pin exact per-run scan counts set `u64::MAX` (a wall
    /// budget is inherently load-sensitive; the budget mechanism
    /// itself is pinned separately with a tight budget).
    owned_watch_run_budget_ns: u64,
    /// Cheap-scan bound for the watch backoff
    /// (`OWNED_WATCH_CHEAP_SCAN_BYTES`); tests that pin the backoff of
    /// every member set `0`.
    owned_watch_cheap_scan_bytes: u64,
    /// Views the owned-child priority deferred last tick: they arm
    /// normally this tick, so a repeatedly-rescheduled child cannot
    /// starve provider-free descendants. Recomputed every tick arm pass.
    child_priority_spared: BTreeSet<ProcessViewId>,
    /// A learned staging mutated the pre-arm inputs since the last
    /// inventory refresh consumed them: shallow-idle frames must not
    /// skip the apply that attaches the new file.
    learned_unapplied: bool,
    /// Run-tree first-map stop service state (`member_stop`): members
    /// stopped at their first map of an uncleared executable file.
    member_stops: member_stop::MemberStopState,
    /// Pids deferred for handles (view-collapse fix7, owner 21:10):
    /// reserve/budget/wait deferrals that owe a retry, each with its
    /// deferral mono-ns (`None` when that clock read failed — ordering
    /// unaffected, delay unmeasured). Members attempt FIRST in the next
    /// round, ahead of window order; the mark is spent on re-attempt,
    /// and departed pids prune every tick beside the scheduler's own
    /// stale set, so the map never outgrows the live scope.
    handles_deferred: BTreeMap<u32, Option<u64>>,
    /// The last measured handles-deferral-to-retry delay in mono-ns
    /// (fix7, owner 21:10): production-measured, internal scheduling
    /// evidence only, never report content. `None` until a marked pid
    /// re-attempts with both clocks readable.
    handles_last_retry_delay_ns: Option<u64>,
    /// A tick freed handles (views or library pins dropped) while a
    /// handles-deferred retry still pends: the next round runs
    /// immediately instead of at the next frame cadence (fix7, owner
    /// 21:10). One-shot, taken by the run loop beside the
    /// learned/exec-recovery takes; it grants no admission authority.
    handles_freed_frame_owed: bool,
    /// The drain was shut down orderly (joined): its channel closing
    /// afterwards is the expected terminal state, not drain death.
    /// Genuine loss at shutdown rides the drain's lost-tail report.
    learned_close_expected: bool,
    prearm: crate::prearm_module::PrearmState,
    /// Pre-arm witness verdicts (WU-13 P-C phase 2): None until a non-run
    /// start_session finalizes the witness; run sessions and failed
    /// startups leave it None (inert builder).
    prearm_witness: Option<BTreeMap<PinnedObjectId, WitnessProof>>,
    /// Live pre-arm witness between `discover_plan` and `start_session`
    /// (WU-13 P-C phase 2, §6.2): started before the scope-start stamp,
    /// finalized after attach. None without `--prearm-module`, when
    /// startup is unavailable, or once finalized.
    prearm_witness_live: Option<
        crate::attach::prearm_witness::StartupWitness<crate::attach::prearm_witness::LiveBackend>,
    >,
    base_counters: DiscoveryCounters,
    /// Cumulative discovery-noise counts across every reported-and-cleared
    /// accumulator (initial discovery, stale-view flushes, live capture):
    /// each clear site merges first, so the report's retry breakdown stays
    /// complete after the live accumulator is dropped. First samples are
    /// retained in memory only and never serialized.
    noise_totals: DiscoveryNoiseAggregator,
    budget: CaptureWorkBudget,
    inventory: Option<inventory::InventoryState>,
    next_view_id: u32,
    /// Retired live-view IDs available for reuse. Allocation pops before
    /// minting, so only simultaneously live views count against the ceiling.
    retired_view_ids: Vec<u32>,
    /// Retired IDs the free list cannot hand out: each still has a
    /// committed row naming it. Maintained at the commit/release
    /// boundary ([`Self::refresh_held_view_ids`], [`Self::release_view_id`],
    /// allocation), so the scheduler arms and the allocation pick read a
    /// count without sweeping the module tables every pass (INV-2: no
    /// per-pass compute scan). Bounded by the ID space.
    held_view_ids: BTreeSet<u32>,
    /// Every view a committed row currently names (live, retired and
    /// reserved alike). Rebuilt by [`Self::refresh_held_view_ids`]
    /// beside the held set — row naming changes only where modules are
    /// assigned, so it stays exact between commits — and read by
    /// [`Self::release_view_id`] for its O(log n) held verdict, so
    /// release pays no per-release table scan either. Bounded by the
    /// committed rows.
    named_view_ids: BTreeSet<u32>,
    /// Whether the last inventory selection left any enumerated scope
    /// member outside the desired set (stashed once per tick, beside the
    /// selection itself, so every path — pressure, zero-cap, over-cap and
    /// under-cap — maintains it). An unselected member is unscanned with
    /// no arrival mark and no queued work, so
    /// [`Self::carried_absence_proven`] requires this to be false: spare
    /// view capacity alone cannot prove no unscanned member sits outside
    /// the admitted set (cooling and otherwise excluded members are the
    /// isolated shape). Same freshness as the arrival marks and queues:
    /// last tick's membership state; no carrier exists before the first
    /// tick stashes it.
    last_selection_deferred_any: bool,
    /// Whether the last scope walk enumerated every member (stashed once
    /// per inventory tick beside the selection bit, and once per
    /// conservative replay by the newcomer-mark freshen). A cgroup member
    /// outside the observer's PID namespace lists as `0` and is omitted
    /// from the PID set with a skip; an unreadable `cgroup.procs` or
    /// directory entry likewise hides members. Absence must be proven
    /// over the full member set, so [`Self::carried_absence_proven`]
    /// requires this to be true: on a partial walk every carrier is kept
    /// and the walk's skips stay filed as the named gap. Distinct from
    /// the selection bit (a complete walk that deferred a listed member).
    /// Defaults true so direct-candidate tests (no tick walked) read as
    /// complete; the first tick/replay stashes the real verdict before
    /// any retirement can use it, and no carrier exists before then.
    last_scope_walk_complete: bool,
    /// Cached [`Self::carried_rows_would_drop`] verdict, qualified by the
    /// exact tick signals that feed it plus the commit-epoch lengths.
    /// Quiet checks (the tick idle gate and both candidate fast-path
    /// gates) ask the same question every tick; without this each asks a
    /// full nested interface/table scan (2,346 entry comparisons for one
    /// 68-entry table). The cache is invalidated on every commit epoch
    /// (inside [`Self::refresh_held_view_ids`], which runs beside every
    /// modules/views assignment except the terminal graph install that
    /// ends the capture), so within one epoch modules/views are fixed and
    /// the tick signals below are the only varying inputs — the key is
    /// exact. A hit returns O(1); a miss recomputes once and stores.
    carried_drop_cache: Option<CarriedDropCache>,
    /// `--max-scan-pids`: how many scope members each scan pass covers.
    max_scan_pids: usize,
    loader_registry: LoaderRegistry,
    owned_initial_exec: Option<OwnedInitialExec>,
    /// The owned run child's PID once `start_owned_session` binds this
    /// engine to an owned run. Under the run-tree cgroup scope every
    /// member view arms its loader (E1), so the pause follows the
    /// direct target's exec chain as it did when runs were exact-PID
    /// captures and short-lived descendants catch first use. Scopes
    /// the run does not own keep exploration.
    owned_run_pid: Option<u32>,
    terminal_batch: Option<TerminalBatch>,
    terminal_journal: Option<TerminalJournal>,
    pending_discovery_records: Vec<QueuedDiscoveryRecord>,
    /// A collected-Finish service call spends this at actual dispatch or
    /// retirement boundaries. Ordinary frames leave it unset.
    collected_finish_actions: Option<usize>,
    /// Round-robin position among the original, still-owned exit assessments.
    collected_finish_assessment_after: Option<ProcessViewId>,
    /// Lap tracker for pending leader-exit assessments at Q (R-26 N1).
    collected_assessment_lap: AssessmentLap,
    /// Publication-input generation counter for the terminal graph fence (§1.3).
    #[allow(dead_code)] // Consumed by T4a (the epoch compare reads it).
    graph_inputs_epoch: u64,
    /// A collected-Finish credit requested the bounded terminal graph (§1.4).
    collected_graph_requested: bool,
    /// The live bounded terminal graph, boxed on the dedicated graph pool (§1.5).
    collected_graph: Option<Box<CollectedGraph>>,
    /// Dedicated accounting pool for the collected graph (box, copies,
    /// preflight, installed backing). One pool per Engine, so per capture;
    /// the graph never charges the registry pool.
    collected_graph_pool: SemanticResourcePool,
    /// The pool an owner granted for parking this engine's retained
    /// views' mount-table reads across passes (the inventory registry's
    /// pool). `None` (a Detailed capture without a registry): views read
    /// their tables one-shot and park nothing.
    mount_park_reserver: Option<SemanticResourceReserver>,
    /// Dedicated accounting pool for counter captures (terminal hold,
    /// keepalive, stages, reads). One pool per Engine, so per capture;
    /// counter captures never charge the graph, registry or test pools.
    counter_pool: SemanticResourcePool,
    /// Test-only CPU count for the counter preflight seam. Production
    /// always reads the host topology.
    #[cfg(test)]
    counter_cpus_override: Option<usize>,
    /// Test-only kill switch for the unchanged-tick candidate fast path.
    /// The equivalence twin compares both modes engine against engine.
    #[cfg(test)]
    disable_empty_tick_fast_path_for_test: bool,
    /// Test-only kill switch for per-commit publication deferral. The
    /// equivalence twin compares both modes engine against engine.
    #[cfg(test)]
    disable_publish_deferral_for_test: bool,
    /// Test-only control for first-candidate reuse. Production always
    /// reuses a proved-identical First candidate; tests default to the
    /// full twin so candidate build-count pins keep their meaning, and
    /// the equivalence twins force either mode per engine (`None`
    /// follows the process-wide environment variable the gate reads).
    #[cfg(test)]
    candidate_reuse_for_test: Option<bool>,
    /// Test-only staging: latch the committed pin-set changed flags between
    /// the tick's First and Final candidate builds, exactly as a
    /// between-builds `check_unchanged` detection would. The reuse twin
    /// arms this on both engines to prove the fence sees the latch.
    #[cfg(test)]
    latch_pinned_changed_between_builds_for_test: bool,
    /// Whether the committed plan, modules, pins and evidence equal what a
    /// full rebuild would produce, as verified by comparison at the last
    /// commit. The rebuild reads committed-plan reuse state, so a commit can
    /// move it and the next rebuild may differ; only a commit whose
    /// candidate compares equal establishes this, and every direct write,
    /// loader-context mutation, cached or hand-built commit, withdrawal or
    /// withholding clears it. The unchanged-tick fast path runs only while
    /// it holds.
    plan_rebuild_stable: bool,
    /// Installed backing of the last completed graph (T4b Install step 4).
    #[allow(dead_code)] // Consumed by T4b.
    graph_backing: Option<Box<GraphBacking>>,
    /// Retired-file handoff chain awaiting the joined terminal detach (T4b).
    retired_files: Option<Box<RetiredFileHandoff>>,
    /// First terminal-graph refusal reason, if any (§1.9).
    #[allow(dead_code)] // Consumed by T4b (the `failed` flag reads it).
    collected_graph_refusal: Option<&'static str>,
    /// Refused graphs retained instead of reclaimed (item 19, T4b).
    #[allow(dead_code)] // Consumed by T4b.
    collected_graph_reclaim_forgotten: u32,
    /// Set while a pause cycle applies its batch (the owned child stopped).
    pause_owned_batch: bool,
    /// Set while a pressure service pass runs inside record dispatch. Nested
    /// record passes observe it and dispatch normally instead of starting a
    /// second service pass, and retirement paths shield the protected pids.
    pressure_service_active: bool,
    /// Set while an inventory tick runs. A tick's own leftover-record passes
    /// dispatch normally; only live-batch dispatch parks a pressure head, so
    /// a service pass can never nest inside the tick it is servicing.
    in_refresh_tick: bool,
    /// The single queued request a pressure service pass may complete. Set
    /// only while `pressure_service_active` holds; the tick scopes every
    /// retirement, rescan, admission and completion set to this pid and
    /// retains every other request with its serial and age.
    pressure_selected: Option<PressureSelection>,
    /// What a pressure service pass must leave untouched: pids named by
    /// undispatched owned records (parked, pending, diverted, terminal and
    /// pause-held), plus the owner views of loader contexts, terminal
    /// owners and selection bindings those records name. Meaningful while
    /// `pressure_service_active` or `pressure_rotation_pending` holds. When
    /// an owned record's ownership cannot be narrowed, `block_all` shields
    /// every retained context instead of guessing an owner from PID alone.
    pressure_protection: PressureProtection,
    /// The held head's service episode: its request snapshot and the
    /// entries one bounded rotation already ruled out. Discarded when the
    /// head settles (dispatch or refusal); a new head starts a new episode.
    pressure_episode: Option<PressureEpisode>,
    /// Set when a head episode re-parks its prefix for another rotation
    /// opportunity: the ordinary tick behind it is suppressed, and
    /// retirement stays shielded until the head settles. Cleared at every
    /// record-pass entry and whenever the head settles.
    pressure_rotation_pending: bool,
    /// Selected-request service passes run (including deferrals): the
    /// rotation instrument. H1 fairness cursors are checkpointed around
    /// each pass, so this — not an H1 counter — measures service.
    pressure_service_passes: u64,
    /// Service passes that ran a real attempt: a scan, an arm, an admission
    /// or a completion with a working clock. Quantum/clock deferrals and
    /// absent candidates advance no attempt.
    pressure_attempts: u64,
    /// The last frame collect stopped at the shared allowance with the
    /// queue not observed empty. Sticky until the scheduler takes it: a
    /// set flag schedules backlog service instead of a full sleep.
    frame_fresh_blocked: bool,
    /// One-shot scheduling hint after an older leader loss or actual global
    /// native retirement settles. It grants no admission authority.
    immediate_exec_recovery_frame: bool,
    pending_global_retirement: Option<RetirementTicket>,
    /// Retired slots the last revival refresh observed physically
    /// detached. A slot clears for revival only when observed detached
    /// on two consecutive refreshes, so reuse is always decided after
    /// the tick that observed completion (the drain barrier).
    revival_observed_detached: BTreeSet<u32>,
    /// Detached slots whose counts the session proved final (entered
    /// equals returned, no START row). Stable while detached: entries
    /// leave when their slot does (revived or withdrawn).
    revival_finalized: BTreeSet<u32>,
    /// Withheld endpoints the post-attach excision could not safely
    /// reclaim (view-collapse fix8 F1): `AttachKey` to the retired
    /// position that retries it in place. Withholding needs clean
    /// partial-link detach and same-key revival reuses the identical
    /// cookie for the identical endpoint, so the clearance is sound
    /// without the two-tick detached/finalized proof. Entries leave
    /// when their key does (revived, withdrawn, or superseded);
    /// bounded by the retired set, refreshed every apply.
    withheld_revivable: BTreeMap<plan::AttachKey, usize>,
    global_retirement_frame_owed: bool,
    /// Terminal-drain quanta that stopped at the shared allowance with
    /// terminal work unfinished. Sticky evidence, like quiescence
    /// overflow: a terminal drain that ends here never claims complete.
    terminal_capacity_backlog: u64,
    /// Diagnostic high-water mark of held ordinary discovery records
    /// (pending plus terminal plus in-flight batch records). Never evidence.
    discovery_held_high_water: usize,
    /// The records the running pause-owned batch was handed.
    held_records: BTreeSet<(u64, u64, u8)>,
    /// Views with at least one loader hit held by a pause stop, and views
    /// where a loader hit, export return, deferred scan or static attach
    /// happened while the child ran. A bound loader context is
    /// pause-protected only in the first set and not in the second.
    paused_loader_views: BTreeSet<ProcessViewId>,
    unpaused_loader_views: BTreeSet<ProcessViewId>,
    /// A live frame's work budget (H-1); `LIVE_FRAME_WORK_BUDGET_NS` except
    /// in tests.
    frame_work_budget_ns: u64,
    /// When the running live frame's work budget ends; `None` outside a
    /// live frame (pause cycles, terminal drains and startup run unbounded).
    frame_deadline_ns: Option<u64>,
    /// Set when this live frame deferred work to the next one.
    frame_deferred: bool,
    /// Live frames that deferred work (F4): scheduling evidence.
    frame_deferrals: u64,
    /// Consecutive live frames that ended with work deferred (H-1). A
    /// deferred frame skips its inventory tick, and a tick whose candidate
    /// build outlasts the frame budget defers its arming, so a host whose
    /// record inflow or build cost exceeds one frame's budget would never
    /// run a complete tick: no newcomer admitted, no late provider armed,
    /// no settled request freed. Bounded by `MAX_DEFERRED_LIVE_FRAMES`.
    deferred_live_frames: u64,
    /// Inventory ticks the starvation bound ran past a deferral (evidence).
    starvation_ticks: u64,
    /// Set while a starvation-bound tick runs: views that still-queued
    /// records name are shielded from refresh and retirement, exactly as
    /// behind a parked pressure prefix.
    starvation_tick_active: bool,
    /// Under-cap polling rescans queued (internal evidence).
    polling_rescans_queued: u64,
    /// Pids whose queued refresh is a polling rescan of an unarmed,
    /// provider-free view (F1). A subset of `refresh_requested`: every site
    /// that drops a refresh without a rescan (retirement, link loss, the
    /// idle-tick clear) drops the poll with it, and the settle drops polls
    /// whose rescan failed (already published) or whose view retired first
    /// (nothing to settle). Only a quantum-deferred poll stays pending,
    /// until its retry settles it. Exploratory eviction needs no prune: a
    /// queued refresh makes a view unevictable, so a polled view is never
    /// a victim.
    polled_pids: BTreeSet<u32>,
    /// The capture's operator-stop flag, checked between work items.
    cancel_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Shared teardown-deferral budget for the current window: at most
    /// 1 s of teardown waiting in total across every scan sharing it.
    /// Owned per window through `begin_teardown_pass` at each pass
    /// entry; scans charge it via `scan_and_pin_with_proof`.
    teardown_deferral: TeardownDeferralBudget,
    scope: Scope,
    hooks: HookRegistry,
    module_hints: Vec<PathBuf>,
    counter_snapshot: CounterSnapshot,
    /// Per-ring submitted totals from the `PRODUCED` map, stashed beside
    /// the userspace readings: the kernel half of the ring cross-check.
    produced: ProducedSnapshot,
    /// Userspace ring readings stashed by the capture loop from the
    /// session's drains (consumed totals, ring positions) for the
    /// per-ring cross-check. Unknown until the first note.
    ring_consumed: crate::ring_accounting::RingConsumed,
    ring_positions: crate::ring_accounting::RingPositions,
    malformed_discovery: u64,
    /// Every refresh intent, owned by admission owner 3 (serials,
    /// relief, completion and reclaim decide there; this engine only
    /// files the disclosure the queue returns).
    refresh_queue: RefreshQueue,
    scheduler: DiscoveryScheduler,
    loader_records_accepted: u64,
    /// Loader hits whose records resolved benignly (accepted, scan
    /// complete, no new provider, no suspicious close) or under pause
    /// proof. At most one per accepted record scan, so never above
    /// `counter_snapshot.loader_hits` by construction; the checker
    /// refuses the report when it is.
    loader_benign_hits: u64,
    timings: CausalTimings,
    physical_gap: crate::attach::PhysicalGapSummary,
    continuity_deferred: bool,
    /// Per-stage wall-time accumulation (Phase 2): scan, pin, bind, plan,
    /// merge, projection, attach, plus the terminal cleanup overhead. The
    /// run loop merges these into its own drain/cleanup spans at snapshot.
    stage_timings: crate::timing::StageTimings,
    /// First-seen arrival marks for diff-discovered newcomers, keyed by pid.
    /// Marked eagerly at diff time (arrival is the first diff); removed on
    /// admission; otherwise kept until the pid leaves the enumerated scope
    /// (one mark per process generation, even after its exit drained).
    /// Bounded by `MAX_NEWCOMER_MARKS`, overflow counted, never silent.
    newcomer_first_seen: crate::timing::NewcomerMarks,
    /// Marked generations whose descendant gap is already counted: by a
    /// drained exit (the generation is gone, no longer pending) or by the
    /// end-of-run sweep. Same keys as a subset of `newcomer_first_seen`.
    newcomer_counted: BTreeMap<u32, NewcomerGapCount>,
    /// Pruned generations already counted as descendant gaps, as
    /// `(pid, lower bound, upper bound)`: a short-lived descendant whose
    /// exit record never drains (e.g. past the terminal drain) still gaps
    /// exactly once, and a late exit inside the bounds never double-counts.
    /// The lower bound is the start of the last scope walk that did not list
    /// the pid, the upper bound the end of the walk that pruned it; a reused
    /// pid is a later generation outside them. Removed on exit match;
    /// bounded by `MAX_NEWCOMER_MARKS`, overflow latched PARTIAL.
    newcomer_gap_pids: BTreeSet<(u32, u64, u64)>,
    /// Latched once the pruned-generation ledger above overflowed.
    newcomer_gap_overflow: bool,
    /// Every pid the last complete scope walk listed (cgroup and system
    /// scope), with the start of the last walk that did not list it, or 0
    /// (capture start) for a pid listed since the first walk: the lower
    /// bound of that pid's current generation.
    scope_listed_since: BTreeMap<u32, u64>,
    /// Start and end of the last scope walk.
    last_scope_walk: Option<(Option<u64>, Option<u64>)>,
    /// Currently listed pids proven to be kernel threads with no
    /// user address space (`PF_KTHREAD` plus empty maps) while live,
    /// with the generation lower bound they were proved under: their
    /// exits never count descendant gaps, matching the deep-scan
    /// exclusion. Fed only by scope walks for newly listed pids; a
    /// departed pid leaves for the history below, and a reused pid
    /// re-classifies on its next listing, so a later user generation
    /// never inherits the live mark (a death plus reuse inside one
    /// walk interval is the documented hole). Bounded: past
    /// `MAX_SCAN_PIDS` new marks drop and count (fail-closed), as do
    /// proofs with no known generation bound (failed clock samples).
    known_kernel_threads: BTreeMap<u32, u64>,
    /// Departed proved-kthread generations as `(pid, lower, upper)`:
    /// the lower bound is the live proof's generation bound, the
    /// upper the end of the walk that found the pid absent (or that
    /// walk's start when the end sample failed; a walk with neither
    /// sample records nothing). A delayed exit record from the old
    /// kthread still skips when its hook timestamp falls inside; a
    /// later user generation reusing the pid counts, since its exit
    /// is past the upper (or past the relisted generation's own
    /// bound). Bounded separately from the live set, oldest evicted
    /// first, so departed entries never block fresh exemptions; an
    /// evicted delayed exit counts (fail-closed).
    departed_kernel_threads: BTreeSet<(u32, u64, u64)>,
    /// Proc root the kernel-thread classifier reads (`/proc` in
    /// production; tests point it at a fixture dir).
    proc_root: PathBuf,
    /// Cached per-pid kernel-thread classifications (§8.2): refreshes
    /// re-stat one directory mtime per pid instead of re-reading and
    /// re-parsing every stat file. Guarded by the directory mtime,
    /// re-classifying from the fresh stat on any guard change, and
    /// pruned to the live scope each pass.
    pid_class_cache: BTreeMap<u32, PidClassCacheEntry>,
    /// Cache guard hits (reused without a stat read) and misses (one
    /// stat read each). Read by the env-gated diagnostics line only.
    pid_cache_hits: u64,
    pid_cache_misses: u64,
    /// Cumulative newcomer queue-age evidence (admissions and drops sample
    /// here; pending counts fill in at snapshot time).
    newcomer_ages: crate::timing::NewcomerStats,
    /// Publication-input revision: bumped on every live-batch mutation of
    /// plan, pins, modules, corroboration, fallback, skips or scan time.
    facts_revision: u64,
    /// The revision whose complete facts were successfully projected publicly.
    /// A staged merge is private and cannot advance this marker.
    published_facts_revision: u64,
    /// One stationary full loader transaction's exact pre-projection plan.
    /// Historical public surfaces can differ, so the projected plan is not
    /// a substitute for the next unchanged planner result.
    loader_plan_cache: Option<LoaderPlanCache>,
    /// Batch-tail publications executed (counter, not timing: the B1 proof).
    tail_publishes: u64,
    /// Batch-tail publications skipped as provably redundant (same proof).
    tail_skips: u64,
    discovery_truncated: u64,
    /// Loader scans and loader rejects settled at a proven process
    /// exit (a subset of `discovery_truncated`). K0's
    /// truncation-growth rule subtracts this from the total, so a
    /// short child that exits before its provider load is processed
    /// leaves no voiding growth. In cgroup and system scopes a scope
    /// departure settles here too, but K0 refuses those scopes by
    /// name, so no consumer reads it there.
    exit_ended_truncations: u64,
    /// The exit-only total above, split by route for the K0 debug
    /// line: [deferred-scan ends (fallback, RT_ADD settle, retirement
    /// sweep), loader rejects (missing-mapping, no-retained-view),
    /// zero-state ends]. The buckets always sum to the total.
    exit_ended_by_route: [u64; 3],
    pending_rejected_keys: BTreeSet<ObjectKey>,
    /// Staged maps keys a same-file generation rotation superseded (the
    /// staged object's pin re-proved in place under the same id) in a
    /// candidate that may never commit. The rotated object can still
    /// attach; a hold on it ends refused only while its provider has no
    /// live probe, because the attach cannot be relied on within the
    /// hold's 1 s bound under churn. Harvested at the bind head from
    /// every candidate, restored around trial builds like the rejected
    /// set, and monotonic: a superseded generation never un-supersedes.
    /// One key per rotated file, the same order as the rejected set.
    pending_superseded_keys: BTreeSet<ObjectKey>,
    pending_retirements: BTreeSet<ProcessViewId>,
    /// Refreshed views a spent tick deep-scan quantum deferred, still owed
    /// their rescan, and the deferral records announced for them. A
    /// deferral postpones a rescan with its request retained; it is a gap
    /// only when that rescan never completes. At capture end the records
    /// stand while any view is still owed and are withdrawn otherwise.
    /// Keyed by the view's allocation, not its pid or reusable id, so a
    /// later view that reuses either never settles a deferral.
    quantum_deferred_views: Vec<(ProcessViewId, ViewAdmission)>,
    /// A deferred view left before its rescan: that rescan can never
    /// run, so the records stand for the rest of the capture. Owed
    /// entries for such views are folded into this flag, which keeps
    /// the owed list bounded by the retained views.
    quantum_deferral_unsettled: bool,
    quantum_deferral_records: Vec<Skipped>,
    /// Views whose export/getter attach filed the no-unique-loader-context
    /// row and whose context has not attached since. Each entry carries
    /// the typed filing cause: a transient missing context settles when
    /// the view later attaches under a unique context (the row announced
    /// a retry that landed; the withdrawal keeps a typed late-attach
    /// row for the unhooked window), while an ambiguity never settles.
    /// Keyed by allocation like the quantum deferrals, so a reused id
    /// never settles another view's row.
    loader_context_gap_views: Vec<LoaderContextGapOwed>,
    /// Subjects with a filed view that left before its context attached:
    /// their rows can never settle, so they stand for the rest of the
    /// capture. Departed entries fold here at release, which keeps the
    /// owed list bounded by the retained views.
    loader_context_gap_unsettled: BTreeSet<LoaderContextGapSubject>,
    retirement_intents: PendingViewRetirements,
    ready_expected_removals: BTreeSet<ProcessViewId>,
    // Original custody and exact Session endpoint proof survive only the
    // existing bounded conservative retirement/replay transaction.
    ended_pid_retirement: Option<PendingEndedPidRetirement>,
    /// Recently ended loader origins for late-record binding (R-1):
    /// recorded only in `Scope::Pid`, on ExpectedRemoval, as the
    /// view's pid, admission time and pin (bounded FIFO). A loader
    /// record with no retained view counts exit-only only when it
    /// matches one by pid and `hook_ts_ns >= admitted_ns` with the
    /// pin still proving exit. That test rejects stale records from
    /// an older process; safety against a later process reusing the
    /// pid comes from the hooks being bound to the process in Pid
    /// scope (kernel pid filter or per-task links). Other scopes
    /// record nothing: K0 refuses them by name, so no consumer reads
    /// the count there.
    ended_loader_origins: VecDeque<EndedLoaderOrigin>,
    expected_target_exit_pending: Option<ProcessViewId>,
    expected_target_exit: bool,
    /// When the expected-target-exit wait armed (wall clock): bounds the
    /// `profile --pid` wait for draining retirement cleanup, so a cleanup
    /// that stays queued ends the capture with a named PARTIAL reason
    /// instead of holding it open until Ctrl-C. `None` until armed;
    /// restarted whenever the drain makes progress, so only a stall with
    /// no progress at all trips the bound.
    expected_target_exit_since: Option<std::time::Instant>,
    /// Per-field low-water marks the wait above compares against:
    /// snapshotted at the arm, set to the current snapshot on every clock
    /// reset, left alone on stalls, cleared whenever the wait disarms. A
    /// wait whose pending was set directly snapshots its marks on its
    /// first observation instead.
    expected_target_exit_blocked: Option<ExpectedTargetExitBlocked>,
    /// Whether the expected-target-exit wait ended by tripping the
    /// no-progress bound (a stall) rather than by draining clear. Set once
    /// on the trip; the capture keeps it so the stop can name the stall on
    /// stderr beside the target-exit marker. Never set on the ordinary
    /// all-clear path.
    expected_target_exit_tripped: bool,
    pending_leader_exit_views: BTreeSet<ProcessViewId>,
    // Kernel lifecycle timestamps only, bounded by pending retained views.
    // None means at least one pending EXIT has unknown ordering.
    pending_leader_exit_order: BTreeMap<ProcessViewId, Option<u64>>,
    counted_leader_exit_views: BTreeSet<ProcessViewId>,
    /// Earliest known leader-exit hook time per view with a queued
    /// assessment (`None`: some exit of the view has unknown order). Kernel
    /// lifecycle timestamps only, pruned when the view is released.
    leader_exit_hook_ns: BTreeMap<ProcessViewId, Option<u64>>,
    /// Latest kernel hook time of any dispatched record from each thread
    /// group other than its own leader-exit hooks (`u64::MAX`: an unstamped
    /// record, unknown order). Bounded by retained pids plus one batch.
    group_last_record_ns: BTreeMap<u32, u64>,
    /// Counted leader-exit views removed after their group provably fully
    /// exited, with their pid and known exit hook time, so capture end can
    /// still judge them. At most one entry per counted view.
    exited_removed_leader_exit_views: BTreeMap<ProcessViewId, (u32, u64)>,
    /// Removal proofs `(pid, exit_ns)` of counted views whose ids went
    /// back to the free list. Not keyed by id, so a later process on a
    /// reused id can never borrow or withdraw them. Capped at the
    /// process-view capacity; past the cap the count simply stays.
    released_leader_exit_proofs: Vec<(u32, u64)>,
    /// Whether every dispatching session so far attached its static probes
    /// process-wide (`None`: no batch yet). A pid-bound session (`--pid`,
    /// `run`, a selected endpoint) cannot see surviving threads, so no
    /// leader-exit loss may be withdrawn in it. Sticky once false.
    static_probes_process_wide: Option<bool>,
    /// Views with a matched EXEC whose PID-bound static links may be dead
    /// while still recorded as attached. At most one marker per retained
    /// view: the next refresh rearms even an unchanged plan, ordinary-delta
    /// churn or a completed rearm clears it, and view removal prunes it.
    exec_rearm_views: BTreeMap<ProcessViewId, Option<u64>>,
    pid_descendant_gaps: u64,
    /// Fresh mid-run admissions inside `pid_descendant_gaps`: the gap
    /// sites for exits, prune and finish sweeps, sentinels,
    /// removal-boundary gaps and the lifecycle floor never bump this.
    /// Read alongside the total; the remainder was never observed.
    pid_descendant_gaps_admitted: u64,
    /// Handed-back run-tree survivors measured at run end. Run-lane only;
    /// annotation beside the paired `run process tree` skip, which carries
    /// the verdict.
    run_tree_handed_back: u64,
    /// Multi-group rebuild windows this capture published: one per rebuilt
    /// group per rebuild transaction. Ungated by scope — a rebuild blinds
    /// its members wherever the capture runs.
    multi_rebuild_gaps: u64,
    /// Mid-capture counting-coverage retirements (see
    /// `coverage_retire`): per-module lossy windows, open until the
    /// module re-attaches or the capture ends, projected onto the
    /// affected records as `coverage_retired` unobserved windows at
    /// every `capture_facts` read; plus the proof-backed zero-mapper
    /// retires parked until a mapper returns. Bounded per module.
    coverage_retire: crate::discovery::coverage_retire::CoverageRetireLedger,
    /// Views whose ExpectedRemoval retirement the original-process pin
    /// proved (the process exited), still awaiting their conservative
    /// replay. Only these can back a zero-mapper retire; an id leaves
    /// when its replay settles or the id is reallocated.
    exit_proven_views: BTreeSet<ProcessViewId>,
    // Both ledgers are capture-local and bounded by the process-view ceiling;
    // only the scalar crosses the render boundary.
    admitted_cgroup_views: BTreeMap<ProcessViewId, CgroupAdmission>,
    /// Per-pid admission counts behind `admitted_cgroup_views`: one entry
    /// per pid on record (open or closed), counting its admissions. The
    /// tick reads the keys instead of rebuilding the pid set from every
    /// admission, so per-tick newcomer work stays proportional to live
    /// admissions, not to admissions since capture start.
    admitted_cgroup_pid_counts: BTreeMap<u32, usize>,
    unmatched_leader_exit_events: BTreeSet<(u32, u64)>,
    /// Ledger exits already attributed to one generation (a live newcomer
    /// mark, a pruned generation, or an admitted view by coalescing): each
    /// exit belongs to one generation, so a later mark never claims it
    /// again. A subset of `unmatched_leader_exit_events` (inserted only
    /// with a ledger entry), so it shares that ledger's bound.
    consumed_leader_exit_events: BTreeSet<(u32, u64)>,
    cgroup_ingress_overflow: bool,
    /// Every leader exit once, before matched/unmatched attribution:
    /// the complete order ledger behind reuse proofs. Gap attribution
    /// consumes `unmatched_leader_exit_events` without erasing the
    /// generation-order fact a later reuse check needs; matched exits,
    /// covered-but-viewless exits, and proved-kthread exits all land
    /// here (a hook-unknown exit proves no ordering and is skipped).
    /// Bounded like the unmatched ledger, with its own honest overflow.
    all_leader_exit_events: BTreeSet<(u32, u64)>,
    exit_order_overflow: bool,
    /// Extensive-mode executable dependency hints (6.14 Option B):
    /// capture-local exe stash, scan-learned paths, and hint counts.
    /// Disabled unless the operator armed `--track-short-lived`.
    extensive: elf_needed::ExtensiveState,
    /// 6.14 Option A exit-time mapping split: capture-local
    /// mapped/unknown counts over the novel unmatched-exit
    /// subpopulation. Read only while extensive mode is armed.
    exit_map: ExitMappingState,
    /// 7.10b (run-tree): the owned direct-child pid for `run`, when
    /// this engine drives an owned capture. `Some` forces the PID
    /// target-exec consumer even under a generation-admitting scope
    /// (the run cgroup); `None` for profile/trace captures.
    extensive_owned: Option<u32>,
    task_uprobe_link_losses: u64,
    next_selection_binding_id: Option<u64>,
    selection_bindings: BTreeMap<u64, SelectionBindingFact>,
    /// Attach owners for manifest-located getter hooks in views that have
    /// no armable loader context (statically linked programs). Each view
    /// gets one id, detached when the view retires.
    view_getter_contexts: BTreeMap<ProcessViewId, LoaderContextId>,
    next_view_getter_context: u16,
    /// Manifest getter contexts of views released before their hooks were
    /// detached; the next pass with a Session detaches them. Cleared from
    /// `view_getter_contexts` at release, so a reused view id never
    /// inherits an old owner.
    orphaned_getter_contexts: Vec<LoaderContextId>,
    /// Views whose manifest getter sites are settled since their last scan
    /// (all mapped getters hooked, or none mapped): skipped until a rescan,
    /// retirement or release, so a tick reads no maps for them.
    getter_sites_settled: BTreeSet<ProcessViewId>,
    /// Dynamically linked views a manifest getter needs a loader context
    /// in: exempt from ownership-gated arming (`loader_arming_gated`)
    /// until released, so the next scan arms them.
    getter_loader_views: BTreeSet<ProcessViewId>,
    /// Views present when the capture started (the owned `run` child
    /// excepted): a table such a process fetched before then gives no
    /// getter return to read.
    startup_views: BTreeSet<ProcessViewId>,
    /// Startup views whose manifest getter hooks attached and have not
    /// returned since. One still here when it retires, or at capture end,
    /// is named (`GETTER_NO_RETURN`): calls through a table it fetched
    /// before the capture were not seen.
    getter_unreturned: BTreeSet<ProcessViewId>,
    /// Views whose loader record scan mapped new objects while a getter
    /// manifest is accepted: the next tick runs their getter pass without
    /// a rescan (a refresh would retire the loader context the record
    /// belongs to, with its deferred scans).
    getter_pass_owed: BTreeSet<ProcessViewId>,
    /// The deduplicated bound-context set behind `loader_discovery`'s
    /// strategy/timing/capture counts (design §9.2). Keyed by the exact
    /// internal `{process generation, bound identity state, load kind}` — so
    /// one context contributes exactly once no matter how many records it
    /// produces, while initial-set and ordinary contexts stay partitioned.
    /// All identity stays out: only the classification is kept, and it is all
    /// that can be rendered.
    loader_contexts: BTreeMap<(ProcessViewId, LoaderAggregateKey, bool), LoaderContextClass>,
    /// Deferred loader memory scans: the hook timestamp plus the deferring
    /// announcement (RT_ADD or RT_DELETE), so the resolving scan can tell
    /// a close completing from an open completing.
    pending_loader_scans: BTreeMap<PendingLoaderScanKey, (u64, u32)>,
    /// One noncausal catch-up owed by each newly armed live PID context.
    /// Context retirement bounds and prunes this independently of RT_ADD work.
    pending_loader_arm_scans: BTreeSet<PendingLoaderScanKey>,
    selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    /// Task 1.6 experiment: broad admission. Set once from
    /// `P11SCOPE_BROAD_ADMIT=1` in `discover_plan` (production) or directly
    /// by broad tests; `false` preserves selected admission everywhere.
    broad_admit: bool,
    /// Metrics captures without an explicit `--counter-mode` name that
    /// remedy in provider-refusal reasons. Set once from the capture args
    /// in `discover_plan`; every live rebuild keeps it.
    counter_hint: bool,
    /// View IDs that have ever contributed provider evidence (a scan or a
    /// live record observed modules for them). Eviction eligibility needs
    /// this history, not just the current state: the capture budget keys
    /// runtime (non-file-backed) table/interface identities by view ID, and
    /// `scan.rs` offers no per-view scrub — so an ID that ever carried such
    /// evidence must never be recycled into a new generation's scan. Only
    /// never-dirty, currently-empty views rotate. Never cleared: IDs are
    /// reused, and a reused dirty ID stays non-rotatable. Bounded by the
    /// view-ID space.
    exploratory_dirty: BTreeSet<ProcessViewId>,
    /// Actual deep-scan executions driven by discovery and inventory
    /// (initial scans, refresh rescans, new-view admissions, loader
    /// rescans) — the E06 oracle alongside maps bytes, never derived from
    /// them.
    deep_scans: u64,
    /// Initial deep-scan selection over the cap (view-collapse fix1):
    /// the counted gap snapshot from `discover_plan`, stamped into
    /// `DiscoveryEvidence` on every `capture_facts()`. `None` under
    /// the cap, so under-cap documents are unchanged.
    deep_scan_selection: Option<render::DeepScanSelection>,
    /// Loader-arm attempts driven by inventory (`arm_loader_or_partial`
    /// calls) — the hook half of the same oracle.
    loader_arms: u64,
    /// Startup T3: initial loader arming (plus the first exports attach,
    /// backlog drain and capture-facts publication) is still owed past
    /// session return. Set only by a non-owned start;
    /// `complete_initial_arming` clears it first, so a second completion
    /// is a no-op, and owned starts never set it (barrier semantics).
    initial_arming_pending: bool,
    /// Inventory ticks started (`refresh_inventory` entries). Names the
    /// dropped pass in the pass-containment gap; healthy ticks never read it.
    inventory_passes: u64,
    /// Dropped-pass aggregates by error text (`note_dropped_pass`): a
    /// count and first/last pass numbers per error, for diagnostics and
    /// tests only. Bounded by distinct error texts. Never published:
    /// the capture carries exactly one fixed gap (`dropped_pass_gap`).
    dropped_pass_gaps: BTreeMap<String, DroppedPassAggregate>,
    /// The one published dropped-pass gap, recorded by the first drop
    /// and never rewritten. Every publishing layer keys gaps by subject
    /// plus reason and only adds, so a rewritten reason would publish a
    /// new entry per drop.
    dropped_pass_gap: Option<Skipped>,
    /// Not-yet-admitted processes held back because their own data broke
    /// the tick candidate on its own (`isolate_broken_newcomers`): each is
    /// left out of admission until its retry pass, so it cannot block
    /// other processes. Pruned when the pid leaves the scope or is
    /// admitted; bounded by the live scope.
    held_back: BTreeMap<u32, HeldBack>,
    /// Processes held back over the capture (each counted once).
    held_back_total: u64,
    /// Forces `inventory_candidate` past the unchanged-tick fast path, so
    /// the isolation baseline takes the same full rebuild as its trials.
    force_full_candidate: bool,
    /// Consecutive dropped tick passes since the last tick that completed
    /// without dropping (batch-tail drops do not count). Past `DROPPED_PASS_RETAIN_LIMIT`, a drop
    /// completes serviced requests so a persistently poisoned tick
    /// stops blocking all later discovery.
    consecutive_dropped_passes: u64,
    /// Cumulative exploratory views evicted by rotation.
    exploratory_evictions: u64,
    /// Cumulative pending newcomers completed without a view by the
    /// probationary probe (Lane-A P3): provider-freedom proven by a
    /// generation-pinned scan, no slot consumed, nothing fabricated.
    probationary_completions: u64,
    #[cfg(test)]
    loader_memory_scan_attempts: usize,
    /// Test-only one-shot: the next `Memory` loader scan fails without
    /// touching the target. Production reaches a failing resolving scan
    /// only through a live exit race (a dead child fails earlier at maps
    /// validation), so the zero-state negative twin forces the failure
    /// and drives the real branch, predicate and settlement past it.
    #[cfg(test)]
    fail_next_loader_memory_scan: bool,
    /// Test-only one-shot: the next `apply_candidate` fails before any
    /// link mutation, driving the pass-containment path past it.
    #[cfg(test)]
    fail_next_apply_for_test: bool,
    /// Replaces the injected apply failure's text when set (fail-closed
    /// coverage for unmarked apply errors).
    #[cfg(test)]
    fail_next_apply_reason_for_test: Option<&'static str>,
    /// Test-only arm: every `apply_candidate` entry clones its candidate
    /// into `captured_candidates_for_test` before the currency check or
    /// any mutation, so tests observe discarded (refused) candidates.
    #[cfg(test)]
    capture_candidates_for_test: bool,
    /// Test-only pre-mutation candidates, oldest first. Populated only
    /// while `capture_candidates_for_test` is armed.
    #[cfg(test)]
    captured_candidates_for_test: Vec<CapturedCandidateForTest>,
    /// Test-only count of `inventory_candidate` calls, for the
    /// pass-containment twins below.
    #[cfg(test)]
    inventory_candidate_calls_for_test: u64,
    /// Test-only seam: skip the tick-tail loader-arm phase, simulating
    /// the production tick whose tail never runs (additions blocked,
    /// frame exhausted). Lets the B1 red twins construct the
    /// no-follow-up tick deterministically: admission commits, but no
    /// post-push apply follows.
    #[cfg(test)]
    skip_tick_arm_for_test: bool,
    /// Test-only stride ledger: budgeted units spent by
    /// `stamp_skipped_arm_marks` (one per pidfd-pinned candidate, five
    /// per fallback-pinned candidate). Twins assert exact spend around
    /// `GRAPH_STRIDE`; `generation_probe_test` counts issued probes.
    #[cfg(test)]
    stamp_units_spent_for_test: u64,
    /// Test-only stride override for stamp passes: `None` spends the
    /// production `GRAPH_STRIDE`. Lets the deferral twins force
    /// mid-pass exhaustion with two views instead of sixty-five.
    #[cfg(test)]
    stamp_stride_for_test: Option<usize>,
    /// Views presented to a loader arm, in presentation order of the
    /// last run: `arm_initial_views` clears and fills this (including
    /// arms that failed — presentation, not success), the owned
    /// prearm path records its child, and the tick arm loop records
    /// every position it presents (including nested ticks serviced
    /// during startup). `attach_initial_exports` stamps only views
    /// outside it. Generation-scoped, not ID-scoped: release removes
    /// the retired ID so a newcomer admitted under a recycled ID
    /// cannot inherit its attempted mark. Never inferred, never
    /// guessed: empty means no arm phase presented anything (direct
    /// attach calls keep prior behavior).
    startup_arms_attempted: BTreeSet<ProcessViewId>,
    /// Test-only one-shot: fail the Nth `inventory_candidate` call
    /// (1-based over the capture), driving the pass-containment path.
    #[cfg(test)]
    fail_inventory_candidate_call_for_test: Option<u64>,
    /// Test-only persistent poison: every `inventory_candidate` whose
    /// refreshed or newly admitted inputs include this pid fails,
    /// modelling one process whose data breaks the whole-tick
    /// candidate. Stays armed until cleared.
    #[cfg(test)]
    fail_candidate_with_pid_for_test: Option<u32>,
    /// Test-only persistent poison: like `fail_candidate_with_pid_for_test`
    /// but failing after the bind, modelling a newcomer whose build
    /// queues pending rejections and then breaks (plan extension can
    /// fail after the bind filled the pending set). Stays armed until
    /// cleared.
    #[cfg(test)]
    fail_candidate_with_pid_after_bind_for_test: Option<u32>,
    /// Test-only: every full candidate rebuild fails (the unchanged-tick
    /// fast path is untouched), modelling committed reuse state that a
    /// fresh rebuild cannot use whatever the newcomers.
    #[cfg(test)]
    fail_full_candidate_rebuild_for_test: bool,
    /// Test-only one-shot: the next live-candidate build fails, modelling
    /// an internal candidate-construction failure inside per-process work.
    /// Consumed on use. Drives observer-wide fatal coverage: the failure
    /// must stay typed fatal, never degrade to a per-process gap.
    #[cfg(test)]
    fail_next_live_candidate_for_test: bool,
    /// Replaces the injected candidate failure's text when set (fail-closed
    /// coverage for unmarked build errors).
    #[cfg(test)]
    fail_next_live_candidate_reason_for_test: Option<&'static str>,
    /// Test-only: newcomer isolation trials allowed before the pass time
    /// budget counts as spent.
    #[cfg(test)]
    isolation_trial_budget_for_test: Option<usize>,
    /// Test-only one-shot: unlink this path inside learned staging,
    /// after the entry link-count check and before the pin, modelling
    /// a deletion (or rename-over) inside that window.
    #[cfg(test)]
    learned_unlink_before_pin_for_test: Option<std::path::PathBuf>,
    #[cfg(test)]
    loader_arm_scan_after_scan: Option<fn(&mut Engine)>,
    /// Test-only: teardown-deferral budget remaining observed by the last
    /// loader-arm `after_scan` probe, so the batch-entry reset twin pins
    /// what the loader phase saw without a real teardown wait.
    #[cfg(test)]
    loader_arm_scan_teardown_remaining_for_test: Option<std::time::Duration>,
    /// Test-only one-shot: observe the teardown budget a record-path
    /// loader scan saw. The arm probe above fires only on the catch-up
    /// path; backlog and finish passes dispatch loader records, so
    /// their entry twins need their own observation point.
    #[cfg(test)]
    loader_record_scan_after_scan: Option<fn(&mut Engine)>,
    /// Test-only one-shot: SIGKILL this pid and reap it immediately
    /// before the next validated loader scan runs, modelling a member
    /// that exits after its record validated but before its scan runs.
    /// Consumed on use. Drives view-to-scan race coverage deterministically.
    #[cfg(test)]
    kill_pid_before_loader_scan_for_test: Option<u32>,
    /// Test-only: replace the next validated scan's counters with these
    /// (models partial evidence collected before a hard mid-scan failure).
    /// Consumed on use; pairs with `fail_loader_scan_result_for_test`.
    #[cfg(test)]
    inject_loader_scan_counters_for_test: Option<DiscoveryCounters>,
    /// Test-only: fail the next validated scan's result after it ran
    /// (models a hard mid-scan failure with partial evidence already
    /// collected). Consumed on use.
    #[cfg(test)]
    fail_loader_scan_result_for_test: bool,
    /// Replaces the injected scan-result failure's text when set.
    #[cfg(test)]
    fail_loader_scan_result_reason_for_test: Option<&'static str>,
    /// Test-only one-shot: SIGKILL this pid and reap it immediately
    /// before the next loader re-pin runs (after revalidation), modelling
    /// a member that exits between the revalidation check and the re-pin.
    /// Consumed on use. Drives re-pin race coverage deterministically.
    #[cfg(test)]
    kill_pid_between_revalidate_and_repin_for_test: Option<u32>,
    /// Test-only: teardown-deferral budget remaining observed by the last
    /// record-path `after_scan` probe.
    #[cfg(test)]
    loader_record_scan_teardown_remaining_for_test: Option<std::time::Duration>,
    /// Test-only one-shot: force the next record-path loader scan to
    /// report incomplete, pinning the `found_complete` plumbing from
    /// the record-path scan to the loader-timing classifier.
    #[cfg(test)]
    loader_force_record_scan_incomplete: bool,
    /// Test-only one-shot: the next loader-arm catch-up authority
    /// re-proof fails, driving the `Err` skip-recording branch past it.
    #[cfg(test)]
    fail_next_loader_arm_authority: bool,
    /// Replaces the injected authority failure's text when set (fail-closed
    /// coverage for resource/internal authority errors).
    #[cfg(test)]
    fail_next_loader_arm_authority_reason_for_test: Option<&'static str>,
    /// Test-only: fail the authority pin-revalidation check with an fstat
    /// error instead of reading pins (covers the validation-error arm).
    #[cfg(test)]
    fail_authority_pins_for_test: bool,
    /// Test-only: fail the authority interpreter-snapshot read instead of
    /// stating the held file (covers the validation-error arm).
    #[cfg(test)]
    fail_authority_snapshot_for_test: bool,
    /// Test-only: one-shot side effect at authority re-proof entry
    /// (production observations still run after it). Drives mid-proof
    /// state flips a live fixture cannot schedule deterministically,
    /// e.g. spending the frame inside the re-proof window.
    #[cfg(test)]
    authority_entered_for_test: Option<AuthorityEnteredEffect>,
    /// Scripted pin-probe answers, consumed in order by the next matching
    /// probe. Test-only: live pins re-observe the kernel on every call, so
    /// a race between two reads (exit proof, then observation failure)
    /// cannot be produced deterministically with live pins.
    #[cfg(test)]
    pin_probe_script: RefCell<VecDeque<PinProbeAnswer>>,
    /// Views a test declares to be in their final exit; the live answer
    /// needs a real dying thread group.
    #[cfg(test)]
    final_exit_views_for_test: BTreeSet<ProcessViewId>,
    /// Caller line seen by the latest `queue_retirement_within` call.
    #[cfg(test)]
    last_retirement_caller_line_for_test: Option<u32>,
    /// Fails the next loader locate with the `ENOENT` an exiting group's
    /// executable or mappings return.
    #[cfg(test)]
    fail_next_loader_locate_for_test: bool,
    /// Replaces the injected locate failure's text when set.
    #[cfg(test)]
    fail_next_loader_locate_reason_for_test: Option<&'static str>,
    #[cfg(test)]
    pub(crate) inject_loader_pin_skip_for_test: Option<Skipped>,
    #[cfg(test)]
    pub(crate) lose_generation_after_arm_for_test: bool,
    /// Graphs created by the barrier (test count, G12/G20/G22/G23).
    #[cfg(test)]
    collected_graphs_created: u32,
    /// Intents Intake visited (test count, G23).
    #[cfg(test)]
    collected_intake_intents: u32,
    /// Authority items the terminal rebind path visited since the test
    /// last reset it: the live-list scans behind one Rebind credit, or
    /// one strided authority-build credit. The bound twin resets it
    /// before every credit and asserts it never exceeds one stride.
    #[cfg(test)]
    graph_authority_visits: usize,
    /// Test-only semantic pool behind `service_collected_finish_records` (D1.2).
    #[cfg(test)]
    collected_test_pool: SemanticResourcePool,
    /// Test-only transport block for `service_collected_finish_records` (G25).
    #[cfg(test)]
    collected_test_transport_pending: bool,
    /// Unkeyed names examined by the latest `names_view_bounded` call (names test).
    #[cfg(test)]
    names_inspected: Cell<usize>,
    /// Test-only process-view allocation/release/eviction log (R3 pressure
    /// diagnostic): every ID minted, freed or rotated, with owned/ambient
    /// and armed/unarmed state at the record time. Never in release bytes.
    /// Named `--pid` views are retained, not minted: their release logs
    /// without a matching allocation.
    #[cfg(test)]
    view_log: Vec<ViewLogEntry>,
    /// Test-only loader-arm attempt outcomes, in attempt order (see
    /// [`ArmOutcomeRecord`]). Never in release bytes.
    #[cfg(test)]
    arm_outcomes: Vec<ArmOutcomeRecord>,
    /// Test-only: force the post-ready initial-arming window to this many
    /// milliseconds. `None` measures the real clock. Scripted completions
    /// arm in microseconds, so the window twin pins a nonzero window
    /// through this seam instead of racing the clock.
    #[cfg(test)]
    initial_arming_window_ms_for_test: Option<u64>,
    /// Tapped `LEADER_EXIT`/`_MAPPINGS` records awaiting transfer to the
    /// process tracker, in dispatch order. Bounded: past
    /// [`crate::history::EXIT_TAP_QUEUE_LIMIT`] an incoming tap for an
    /// already-queued pid replaces that pid's oldest tap (kept, not
    /// counted — nothing is lost), so the newest generation is kept;
    /// otherwise the incoming tap drops (counted). Only captures with
    /// an EVENTS consumer tap at all; the rest disable intake.
    exit_taps: VecDeque<crate::history::ExitTap>,
    /// Full-queue tap drops for pids with no queued tap, never silent.
    /// Same-pid replacements are not drops (the newer exit matches
    /// every generation the older one matched) and are not counted.
    exit_tap_overflow: u64,
    /// Exit-tap intake switch. Commands whose capture drains EVENTS and
    /// transfers taps (profile with an EVENTS policy, trace) leave it
    /// on; commands that never transfer (metrics policies) disable it,
    /// so their exits cost one branch instead of filling the bounded
    /// queue and then paying a scan per exit. Default on: forgetting to
    /// disable only fills a counted queue, while forgetting to enable
    /// would leak rows silently.
    exit_taps_enabled: bool,
}

/// Consecutive drops that keep serviced requests queued for retry
/// before a further drop completes them: two retries cover transient
/// faults, then the capture degrades instead of stalling.
const DROPPED_PASS_RETAIN_LIMIT: u64 = 2;

/// Named gap for processes held back from admission: fixed text, so the
/// published output keeps one entry however many processes are held.
const HELD_BACK_SUBJECT: &str = "live process admission";
const HELD_BACK_REASON: &str =
    "a process whose data broke the inventory pass is held back from admission and retried later";
/// Named gap for live newcomers held behind exhausted view capacity with no
/// evictable view anywhere: ordinary relief cannot free a slot, so the
/// waiters stay queued until a view exits. Fixed text, so the published
/// output keeps one entry however many newcomers wait; pending still counts
/// them every tick and the end-of-run sweep counts leftovers.
const CAPACITY_NO_VICTIM_SUBJECT: &str = "live process admission";
/// The live-loss row for a consumed refresh request refused at a full
/// queue that no later pass can service (v0.7.1 wording, run-path R2).
const REFRESH_QUEUE_DROPPED_REASON: &str =
    "refresh requests exceeded the bounded pending queue; excess requests were dropped";
const CAPACITY_NO_VICTIM_REASON: &str = "capture process-view capacity was exhausted with no evictable view; a live newcomer waited for admission";
/// Named gap for the startup initial loader arming (T3): every completion
/// path — a fatal arm, a stop, a staging/backlog/publish failure, and the
/// clean post-ready window — files under this one subject.
const INITIAL_ARMING_SUBJECT: &str = "initial loader arming";
/// Named gap for a capture work interval that exhausted the renewing
/// work ceiling (controller ruling 11:38): fixed text, so the
/// published output keeps one entry however many intervals exhaust.
pub(crate) const WORK_INTERVAL_GAP_SUBJECT: &str = "live discovery work budget";
pub(crate) const WORK_INTERVAL_GAP_REASON: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";

/// Minimum spacing between discovery batches serviced between initial
/// loader arms: a late provider arriving during post-ready arming is
/// admitted within about this long of its record instead of waiting for
/// the whole initial set, while one arm's fixed costs stay amortized
/// between batches. Provisional — ratify by measurement.
const INITIAL_ARMING_YIELD_INTERVAL_NS: u64 = 250_000_000;

/// Minimum initial views visited between discovery batches serviced
/// during initial arming (the first batch is unrationed): bounds how far
/// ambient churn can stretch the arming window — at the 256-view cap at
/// most 32 batches interleave — while a late provider still waits at
/// most a few arms. Provisional — ratify by measurement.
const INITIAL_ARMING_YIELD_VIEWS: u64 = 8;
/// Retry delay for a held-back process, in inventory passes; doubles per
/// repeated isolation up to `HELD_BACK_RETRY_BASE_PASSES << 6`.
const HELD_BACK_RETRY_BASE_PASSES: u64 = 8;

/// One held-back process: how often it was isolated and the inventory
/// pass from which admission retries it.
struct HeldBack {
    strikes: u32,
    retry_pass: u64,
    /// The held generation's `/proc` start time: a reused pid with a
    /// different start time does not inherit the hold.
    start_time: Option<u64>,
}

/// What newcomer isolation decided for one failing pass.
struct NewcomerIsolation {
    candidate: LiveCandidate,
    held: BTreeSet<u32>,
    deferred: BTreeSet<u32>,
}

/// Internal dropped-pass aggregate for one error text: how many passes
/// dropped with it, and the first/last pass numbers (diagnostics only).
struct DroppedPassAggregate {
    count: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    first_pass: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    last_pass: u64,
}

#[cfg(test)]
impl Engine {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LoaderAggregateKey {
    Unbound,
    Bound(PinnedTimingKey),
    BoundUnkeyed(LoaderContextId),
}

impl Ord for LoaderAggregateKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;

        match (self, other) {
            (Self::Unbound, Self::Unbound) => Ordering::Equal,
            (Self::Unbound, _) => Ordering::Less,
            (_, Self::Unbound) => Ordering::Greater,
            (Self::Bound(left), Self::Bound(right)) => left.cmp(right),
            (Self::Bound(_), Self::BoundUnkeyed(_)) => Ordering::Less,
            (Self::BoundUnkeyed(_), Self::Bound(_)) => Ordering::Greater,
            (Self::BoundUnkeyed(left), Self::BoundUnkeyed(right)) => left.get().cmp(&right.get()),
        }
    }
}

impl PartialOrd for LoaderAggregateKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One exact live-loader context, classified. `bound` is the §9.2 strategy
/// (`debug_state_every_hit` when the exact `_dl_debug_state` context was
/// armed, `unavailable` otherwise); `initial_set` selects which of the two
/// timing groups it counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoaderContextClass {
    bound: bool,
    initial_set: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingLoaderScanKey {
    view: ProcessViewId,
    context: LoaderContextId,
}

/// Which loader hit a record-driven scan classifies for benign-hit
/// accounting: its own announcement, plus — for a completion — the
/// announcement it resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderHitClass {
    /// An RT_ADD/RT_DELETE record's own scan.
    Announced(u32),
    /// An RT_CONSISTENT scan; `resolving` is the deferred announcement
    /// it completes, or `None` when no announcement is pending (a failed
    /// or refcount open, which fires no RT_ADD of its own).
    Consistent { resolving: Option<u32> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderScanMode {
    Memory,
    MetadataOnly,
}

impl Ord for PendingLoaderScanKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.view, self.context.get()).cmp(&(other.view, other.context.get()))
    }
}

impl PartialOrd for PendingLoaderScanKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Default)]
struct CaptureFacts {
    next_module_id: u32,
    module_ids: BTreeMap<PinnedTimingKey, plan::ModuleId>,
    module_keys: BTreeMap<plan::ModuleId, PinnedTimingKey>,
    history: CaptureHistory,
    staged: Option<CaptureHistory>,
    /// Open pin-omission windows (one per filed planned-object gap,
    /// first filing wins per history key and object): each settles at
    /// capture end with proof or stands as its skip.
    pin_omission_windows: Vec<PinOmissionWindow>,
    /// Pre-stage window snapshot for the capture-start transaction:
    /// a failed start attempt voids its windows (and any rejoin or
    /// loss-latch observation its staged merges made) on rollback.
    staged_omissions: Option<Vec<PinOmissionWindow>>,
    /// Omissions proven healed at capture end, published as notes.
    settled_pin_omission_notes: Vec<render::PinOmissionNote>,
}

/// Baseline identity for one omission window: the last proven full
/// opened identity observed for the window's file before the omission.
/// The rejoin must equal it exactly, like-for-like
/// ([`PinnedTimingKey`]: maps key, held-fd identity, content digest),
/// so a same-device/same-inode file with changed bytes never settles.
#[derive(Debug, Clone)]
enum OmissionBaseline {
    /// No baseline was observable at filing (the file was never pinned
    /// before the omission): sameness is unprovable, so the skip stands
    /// permanently. Never settles, by design.
    Unprovable,
    /// One file to re-observe: a module's (S1/S2/S3-module via the
    /// module registry, S4 via the committed pins) or an orphan slot's
    /// own (S5 via the committed slot pin).
    Identity(PinnedTimingKey),
    /// A pin-bearing slot dropped with its module (hg F2 subtype): the
    /// slot's live pin at filing plus the publisher module's baseline.
    /// Both files prove separately; module healing alone never settles
    /// the slot-object skip.
    DroppedSlot {
        slot: PinnedTimingKey,
        module: PinnedTimingKey,
    },
}

/// One filed pin-omission gap awaiting capture-end settlement: the
/// provenance to re-identify the planned object, the identity baseline
/// to re-observe, the per-module loss surfaces snapshotted at omission,
/// and the commit-observed heal state below. The window proves healed
/// only when a canonical committed-state observation (live-candidate
/// commit, projection merge, or final settle — never an uncommitted
/// candidate store) saw the baseline identity pinned after the
/// omission, that identity never wavered, and no per-module loss
/// surface moved. Nothing here reads end-state plan rows: retired rows
/// leave the live plan while their rendered history and sticky loss
/// records persist.
#[derive(Debug, Clone)]
struct PinOmissionWindow {
    provenance: PinGapProvenance,
    history_key: (String, String),
    omitted_ns: u64,
    baseline: OmissionBaseline,
    /// The module's entry-loss records at filing, as (subject, reason):
    /// full records, so a replacement masks nothing. Count-only in the
    /// note; the proof compares sets.
    entries_skipped: BTreeSet<(String, String)>,
    /// The module's history-skip records at filing (occurrence to
    /// record): history skips are append-only first-wins, so endpoint
    /// equality of the full map is a sound no-movement proof.
    history_skips: BTreeMap<DecodedOccurrence, Skipped>,
    /// The module's refusal record at filing, if any: refusals replace
    /// (prefix over whole), so the boolean was unsound; the full record
    /// is compared.
    refusal: Option<(Skipped, plan::RefusalKind)>,
    /// The module's lowering record at filing, if any: lowerings are a
    /// high-water mark, so the full record is compared.
    lowering: Option<Skipped>,
    /// Latched once any sweep saw a loss surface differ from its filing
    /// snapshot, in any direction: a loss that arrives and withdraws
    /// mid-window still moved, so the skip stands.
    loss_moved: bool,
    /// Latched once any sweep saw a pin with a baseline file's maps key
    /// but a different full identity (changed bytes, touch, bind-mount
    /// re-pin): the file was not stable across the window, so a
    /// recorded rejoin is stale and the skip stands. Absence never
    /// latches (retirement after a rejoin still proves the heal).
    identity_diverged: bool,
    /// First committed-state observation that saw the baseline identity
    /// pinned after the omission, if any. None means the pin never
    /// came back.
    rejoined: Option<PinRejoin>,
    /// Dropped-slot windows only: the first committed-state observation
    /// that saw the publisher module's baseline pinned after the omission.
    module_rejoined: Option<PinRejoin>,
    /// Entry-loss records from the last committed state that still carried
    /// the row (the omission snapshot while the row was never seen
    /// again): entry losses land on live plan rows, so the last
    /// sighting bounds the window; the unobserved tail past retirement
    /// carries no live claimant to lose entries for.
    last_seen_entries_skipped: BTreeSet<(String, String)>,
    /// False once any committed-state observation saw the module row
    /// re-keyed to a different file. Slots carry no key baseline, so
    /// only module rows move this.
    key_stable: bool,
}

/// One observed post-omission pinning: when a committed-state
/// observation saw the baseline file pinned, with its full opened
/// identity.
#[derive(Debug, Clone)]
struct PinRejoin {
    ns: u64,
    timing: PinnedTimingKey,
}

/// Equality of two names (§8.3): length first, then a same-address
/// shortcut (one pointer comparison instead of a memcmp), then content.
/// Same address plus same length means the same live bytes. Exactly
/// `str` equality.
fn decoded_name_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_ptr() == right.as_ptr() || left == right
}

/// Order of two names (§8.3): same-address names compare equal by
/// pointer instead of memcmp; everything else compares by content.
/// Exactly `str` order.
fn decoded_name_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        return std::cmp::Ordering::Equal;
    }
    left.cmp(right)
}

/// Order of two shared opened identities (§8.3): the same allocation
/// compares equal without walking its content. Exactly the content
/// order otherwise.
fn shared_key_cmp(left: &Arc<PinnedTimingKey>, right: &Arc<PinnedTimingKey>) -> std::cmp::Ordering {
    if Arc::ptr_eq(left, right) {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of two static function names (§8.3): the same static compares
/// equal by pointer instead of memcmp. Exactly `str` order otherwise.
fn static_name_cmp(left: &'static str, right: &'static str) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of one decoded-target key (§8.3): static-name order, then
/// shared-key order, then offset. Exactly the tuple order; shared by
/// the occurrence sort and its run detection so grouping matches.
fn decoded_target_key_cmp(
    left: &(&'static str, Arc<PinnedTimingKey>, u64),
    right: &(&'static str, Arc<PinnedTimingKey>, u64),
) -> std::cmp::Ordering {
    static_name_cmp(left.0, right.0)
        .then_with(|| shared_key_cmp(&left.1, &right.1))
        .then_with(|| left.2.cmp(&right.2))
}

#[derive(Debug, Clone)]
enum DecodedOccurrence {
    /// One exact decoded target occurrence, in the one keyspace every source
    /// shares: a manifest corroborating a scanned entry names the same
    /// occurrence and is counted once, as the schema requires.
    ///
    /// `name` borrows the scanner's static function name (a manifest name
    /// is owned) and `object` is shared per opened object, so re-inserting
    /// an already-known occurrence allocates nothing. Both compare by
    /// content, exactly as the owned `String`/`PinnedTimingKey` did.
    Target {
        module: plan::ModuleId,
        name: std::borrow::Cow<'static, str>,
        object: Arc<PinnedTimingKey>,
        file_offset: u64,
        occurrence: usize,
    },
    ScanSkip {
        module: plan::ModuleId,
        subject: String,
        reason: String,
        occurrence: usize,
    },
    ManifestFunction {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
        function: usize,
    },
    Selection {
        module: plan::ModuleId,
        provider: PinnedTimingKey,
        table_file_offset: u64,
        version: (u8, u8),
        ordinal: u16,
        name: &'static str,
        object: Option<(PinnedTimingKey, u64)>,
    },
}

impl PartialEq for DecodedOccurrence {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Target {
                    module: left_module,
                    name: left_name,
                    object: left_object,
                    file_offset: left_offset,
                    occurrence: left_occurrence,
                },
                Self::Target {
                    module: right_module,
                    name: right_name,
                    object: right_object,
                    file_offset: right_offset,
                    occurrence: right_occurrence,
                },
            ) => {
                left_module == right_module
                    && decoded_name_eq(left_name, right_name)
                    && (Arc::ptr_eq(left_object, right_object) || left_object == right_object)
                    && left_offset == right_offset
                    && left_occurrence == right_occurrence
            }
            (
                Self::ScanSkip {
                    module: left_module,
                    subject: left_subject,
                    reason: left_reason,
                    occurrence: left_occurrence,
                },
                Self::ScanSkip {
                    module: right_module,
                    subject: right_subject,
                    reason: right_reason,
                    occurrence: right_occurrence,
                },
            ) => {
                left_module == right_module
                    && left_subject == right_subject
                    && left_reason == right_reason
                    && left_occurrence == right_occurrence
            }
            (
                Self::ManifestFunction {
                    module: left_module,
                    manifest: left_manifest,
                    surface: left_surface,
                    function: left_function,
                },
                Self::ManifestFunction {
                    module: right_module,
                    manifest: right_manifest,
                    surface: right_surface,
                    function: right_function,
                },
            ) => {
                left_module == right_module
                    && left_manifest == right_manifest
                    && left_surface == right_surface
                    && left_function == right_function
            }
            (
                Self::Selection {
                    module: left_module,
                    provider: left_provider,
                    table_file_offset: left_offset,
                    version: left_version,
                    ordinal: left_ordinal,
                    name: left_name,
                    object: left_object,
                },
                Self::Selection {
                    module: right_module,
                    provider: right_provider,
                    table_file_offset: right_offset,
                    version: right_version,
                    ordinal: right_ordinal,
                    name: right_name,
                    object: right_object,
                },
            ) => {
                left_module == right_module
                    && left_provider == right_provider
                    && left_offset == right_offset
                    && left_version == right_version
                    && left_ordinal == right_ordinal
                    && left_name.len() == right_name.len()
                    && (left_name.as_ptr() == right_name.as_ptr() || left_name == right_name)
                    && left_object == right_object
            }
            _ => false,
        }
    }
}

impl Eq for DecodedOccurrence {}

impl PartialOrd for DecodedOccurrence {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DecodedOccurrence {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (
                Self::Target {
                    module: left_module,
                    name: left_name,
                    object: left_object,
                    file_offset: left_offset,
                    occurrence: left_occurrence,
                },
                Self::Target {
                    module: right_module,
                    name: right_name,
                    object: right_object,
                    file_offset: right_offset,
                    occurrence: right_occurrence,
                },
            ) => left_module
                .cmp(right_module)
                .then_with(|| decoded_name_cmp(left_name, right_name))
                .then_with(|| shared_key_cmp(left_object, right_object))
                .then_with(|| left_offset.cmp(right_offset))
                .then_with(|| left_occurrence.cmp(right_occurrence)),
            (
                Self::ScanSkip {
                    module: left_module,
                    subject: left_subject,
                    reason: left_reason,
                    occurrence: left_occurrence,
                },
                Self::ScanSkip {
                    module: right_module,
                    subject: right_subject,
                    reason: right_reason,
                    occurrence: right_occurrence,
                },
            ) => (left_module, left_subject, left_reason, left_occurrence).cmp(&(
                right_module,
                right_subject,
                right_reason,
                right_occurrence,
            )),
            (
                Self::ManifestFunction {
                    module: left_module,
                    manifest: left_manifest,
                    surface: left_surface,
                    function: left_function,
                },
                Self::ManifestFunction {
                    module: right_module,
                    manifest: right_manifest,
                    surface: right_surface,
                    function: right_function,
                },
            ) => (left_module, left_manifest, left_surface, left_function).cmp(&(
                right_module,
                right_manifest,
                right_surface,
                right_function,
            )),
            (
                Self::Selection {
                    module: left_module,
                    provider: left_provider,
                    table_file_offset: left_offset,
                    version: left_version,
                    ordinal: left_ordinal,
                    name: left_name,
                    object: left_object,
                },
                Self::Selection {
                    module: right_module,
                    provider: right_provider,
                    table_file_offset: right_offset,
                    version: right_version,
                    ordinal: right_ordinal,
                    name: right_name,
                    object: right_object,
                },
            ) => left_module
                .cmp(right_module)
                .then_with(|| left_provider.cmp(right_provider))
                .then_with(|| left_offset.cmp(right_offset))
                .then_with(|| left_version.cmp(right_version))
                .then_with(|| left_ordinal.cmp(right_ordinal))
                .then_with(|| decoded_name_cmp(left_name, right_name))
                .then_with(|| left_object.cmp(right_object)),
            (left, right) => Self::variant_rank(left).cmp(&Self::variant_rank(right)),
        }
    }
}

impl DecodedOccurrence {
    /// Variant order is declaration order, exactly as derived.
    fn variant_rank(occurrence: &DecodedOccurrence) -> u8 {
        match occurrence {
            DecodedOccurrence::Target { .. } => 0,
            DecodedOccurrence::ScanSkip { .. } => 1,
            DecodedOccurrence::ManifestFunction { .. } => 2,
            DecodedOccurrence::Selection { .. } => 3,
        }
    }
}

/// `DecodedOccurrence::Target` keeps the owned key's equality and order:
/// a borrowed and an owned name, and two separately built shared identities
/// for one object, are one occurrence; the set orders like the owned tuple.
#[cfg(test)]
mod decoded_occurrence_key_tests {
    use super::*;
    use crate::discovery::identity::test_fixture::{SHA, overlay, pin_set};
    use std::borrow::Cow;

    #[test]
    fn target_occurrences_compare_like_the_owned_key() {
        let pins = pin_set(&[(overlay(1), SHA, 1), (overlay(2), SHA, 1)], true);
        let keys: Vec<PinnedTimingKey> = pins
            .pinned()
            .map(|pin| pins.owned_timing_key(pin.id).unwrap())
            .collect();
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
        let target = |module: u32, name: Cow<'static, str>, key: usize, offset: u64| {
            DecodedOccurrence::Target {
                module: plan::ModuleId(module),
                name,
                object: Arc::new(keys[key].clone()),
                file_offset: offset,
                occurrence: 0,
            }
        };
        assert_eq!(
            target(0, Cow::Borrowed("C_Sign"), 0, 8),
            target(0, Cow::Owned("C_Sign".to_string()), 0, 8)
        );
        let mut set = BTreeSet::new();
        assert!(set.insert(target(0, Cow::Borrowed("C_Sign"), 0, 8)));
        assert!(!set.insert(target(0, Cow::Owned("C_Sign".into()), 0, 8)));
        let shapes: [(u32, &'static str, usize, u64); 6] = [
            (1, "C_Init", 0, 1),
            (0, "C_Sign", 1, 8),
            (0, "C_Sign", 0, 9),
            (0, "C_Final", 1, 2),
            (0, "C_Sign", 0, 8),
            (0, "C_SignInit", 0, 0),
        ];
        for (module, name, key, offset) in shapes {
            set.insert(target(module, Cow::Owned(name.to_string()), key, offset));
        }
        let mut owned: Vec<_> = shapes
            .iter()
            .map(|(module, name, key, offset)| {
                (*module, name.to_string(), keys[*key].clone(), *offset)
            })
            .collect();
        owned.sort();
        owned.dedup();
        let ordered: Vec<_> = set
            .iter()
            .map(|occurrence| match occurrence {
                DecodedOccurrence::Target {
                    module,
                    name,
                    object,
                    file_offset,
                    ..
                } => (module.0, name.to_string(), (**object).clone(), *file_offset),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(ordered, owned);
    }

    /// The comparison fast paths (§8.3) preserve owned-tuple order
    /// exactly: same-static borrows, borrowed-vs-owned twins,
    /// prefix-sharing names, and occurrence ties all order like the
    /// owned `(module, name, object, offset, occurrence)` tuple.
    #[test]
    fn target_order_matches_owned_tuples_across_borrowed_and_owned_names() {
        let pins = pin_set(&[(overlay(1), SHA, 1), (overlay(2), SHA, 1)], true);
        let keys: Vec<PinnedTimingKey> = pins
            .pinned()
            .map(|pin| pins.owned_timing_key(pin.id).unwrap())
            .collect();
        assert_eq!(keys.len(), 2);
        let target =
            |module: u32, name: Cow<'static, str>, key: usize, offset: u64, occurrence: usize| {
                DecodedOccurrence::Target {
                    module: plan::ModuleId(module),
                    name,
                    object: Arc::new(keys[key].clone()),
                    file_offset: offset,
                    occurrence,
                }
            };
        // (module, name, borrowed?, key, offset, occurrence).
        let shapes: [(u32, &'static str, bool, usize, u64, usize); 9] = [
            (0, "C_Sign", true, 0, 8, 0),
            (0, "C_Sign", true, 0, 8, 0),
            (0, "C_Sign", false, 0, 8, 1),
            (0, "C_SignInit", true, 0, 0, 0),
            (0, "C_Final", false, 1, 2, 0),
            (1, "C_Init", true, 0, 1, 0),
            (0, "C_Sign", false, 1, 8, 0),
            (0, "C_GetInfo", true, 1, 8, 0),
            (0, "C_GetInfo", false, 0, 8, 0),
        ];
        let mut set = BTreeSet::new();
        for (module, name, borrowed, key, offset, occurrence) in shapes {
            let name = if borrowed {
                Cow::Borrowed(name)
            } else {
                Cow::Owned(name.to_string())
            };
            set.insert(target(module, name, key, offset, occurrence));
        }
        let mut owned: Vec<_> = shapes
            .iter()
            .map(|(module, name, _, key, offset, occurrence)| {
                (
                    *module,
                    name.to_string(),
                    keys[*key].clone(),
                    *offset,
                    *occurrence,
                )
            })
            .collect();
        owned.sort();
        owned.dedup();
        let ordered: Vec<_> = set
            .iter()
            .map(|occurrence| match occurrence {
                DecodedOccurrence::Target {
                    module,
                    name,
                    object,
                    file_offset,
                    occurrence,
                } => (
                    module.0,
                    name.to_string(),
                    (**object).clone(),
                    *file_offset,
                    *occurrence,
                ),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(ordered, owned);
    }
}

impl DecodedOccurrence {
    fn module(&self) -> plan::ModuleId {
        match self {
            Self::Target { module, .. }
            | Self::ScanSkip { module, .. }
            | Self::ManifestFunction { module, .. }
            | Self::Selection { module, .. } => *module,
        }
    }
}

impl TableOccurrence {
    fn module(&self) -> plan::ModuleId {
        match self {
            Self::Scan { module, .. } | Self::Manifest { module, .. } => *module,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SurfaceOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        walk: String,
        functions: usize,
        occurrence: usize,
    },
    Interface {
        module: plan::ModuleId,
        index: usize,
        name_class: &'static str,
        version: (u8, u8),
        walk: String,
        functions: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TableOccurrence {
    Scan {
        module: plan::ModuleId,
        version: (u8, u8),
        entries: usize,
        occurrence: usize,
    },
    Manifest {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
struct CaptureHistory {
    modules: BTreeMap<plan::ModuleId, render::DiscoveredModule>,
    decoded: BTreeSet<DecodedOccurrence>,
    surfaces: BTreeMap<SurfaceOccurrence, plan::SurfaceSummary>,
    tables: BTreeMap<TableOccurrence, plan::TableSummary>,
    skips: BTreeMap<DecodedOccurrence, Skipped>,
    losses: BTreeMap<(String, String), Skipped>,
    /// Scan gaps contradicted by a later same-path nonempty table; exact keys
    /// keep persistent counters from resurrecting them after that table retires.
    /// Written by `record_object_skips` on suppression and by `merge_current`;
    /// read by both through `scan_gap_key`.
    scan_gap_tombstones: BTreeSet<(String, String)>,
    refusals: BTreeMap<plan::ModuleId, (Skipped, plan::RefusalKind)>,
    /// At-capacity semantic lowerings, one high-water entry per module
    /// beside `refusals`: the module attached (partial coverage), so
    /// its lowering must never replace — or be replaced by — a
    /// refusal or omission for the same module.
    lowerings: BTreeMap<plan::ModuleId, Skipped>,
    fallbacks: BTreeMap<(u32, u32), render::ManifestObjectFallback>,
    corroboration_tombstones: BTreeSet<plan::ModuleId>,
    /// §4.12 outcomes re-derived after attach. Corroboration is a
    /// capture-lifetime fact: once the scan reached this object, a view
    /// retiring later does not unsay it, so the outcome is retained here
    /// rather than recomputed from whatever the current pin set happens to
    /// show. A fresher reading replaces it; only a corroboration tombstone
    /// revokes it.
    recorroborated: BTreeMap<plan::ModuleId, Corroboration>,
    /// Every module the capture-end pass has ever derived a `Conflict` for.
    /// Corroboration is revocable and replaceable, so `recorroborated` above
    /// changes; a disagreement the capture actually observed is neither, and
    /// counting it off that map would let a tombstone or a later agreement
    /// decrement `discovery_conflicts`. Nothing is ever removed from this set —
    /// it is the derived half of the same high-water mark `conflicts` is.
    conflicted: BTreeSet<plan::ModuleId>,
    fallback_tombstones: BTreeSet<(u32, u32)>,
    conflicts: u64,
    /// The latched attach-time base only — never the published value. It stays
    /// a pure high-water mark of `current.uncorroborated`, so it can never drop
    /// below what the plan reports; the derived corroborations subtracted from
    /// it and the tombstone gaps added to it are separate facts, kept
    /// separately and combined once, in `discovery`.
    uncorroborated: u64,
    /// Proofs a later exact identity collision revoked, for modules that were
    /// *not* corroborated by the capture-end re-derivation. Each is a gap the
    /// base above never counted, so it is additive and permanent — mixing it
    /// into the base would let another module's re-derivation subtract it away.
    uncorroborated_tombstones: u64,
    /// The high-water mark of `plan.uncorroborated_candidates`. The plan's
    /// counter is current-state — a live merge that bypasses a spilled table
    /// resolves it — but omission exposure is capture-lifetime evidence: a
    /// run that spilled and then settled must still report the earlier
    /// omission, so every merge latches the maximum and `discovery`
    /// publishes it. Nothing here ever decreases.
    uncorroborated_candidates: u64,
    scan_unavailable: Option<String>,
    scan_ms: u64,
    vendor_interfaces: usize,
    interface_list: String,
    selection_inventory: BTreeMap<ExactSelectionTable, Vec<InventorySurfaceKey>>,
    selection_surfaces: BTreeSet<InventorySurfaceKey>,
    manifest_selection_ordinals: BTreeSet<u32>,
    selections: Vec<LiveSelectionTuple>,
    selection_truncated: bool,
    standard_exports: BTreeMap<plan::ModuleId, BTreeSet<StandardExportFact>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StandardExportFact {
    Present,
    Absent,
    Outside,
}

/// Historical schema spelling for a proven absent optional export. Version
/// metadata never makes an observed absence a discovery failure.
fn standard_export_status(exports: Option<&BTreeSet<StandardExportFact>>) -> &'static str {
    let Some(exports) = exports.filter(|facts| facts.len() == 1) else {
        return "unresolved";
    };
    match exports.first() {
        Some(StandardExportFact::Present) => "present",
        Some(StandardExportFact::Absent) => "legacy_absent",
        Some(StandardExportFact::Outside) => "outside_module",
        None => "unresolved",
    }
}

const MAX_LIVE_SELECTION_TUPLES: usize = 16;
const MAX_LIVE_SELECTION_MATCHES: usize = 16;
const MAX_LIVE_SELECTION_SURFACES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExactSelectionTable {
    view: ProcessViewId,
    provider: PinnedTimingKey,
    address: u64,
    file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InventorySurfaceKind {
    Legacy,
    Interface,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PrivateSelectionName {
    Legacy,
    Null,
    ExactStandard,
    Other(Vec<u8>),
    OtherUnmergeable(ProcessViewId, usize),
    Unreadable(ProcessViewId, usize),
}

impl PrivateSelectionName {
    fn class(&self) -> Option<SelectionNameClass> {
        match self {
            Self::Legacy => None,
            Self::Null => Some(SelectionNameClass::Null),
            Self::ExactStandard => Some(SelectionNameClass::ExactStandard),
            Self::Other(_) | Self::OtherUnmergeable(_, _) => Some(SelectionNameClass::Other),
            Self::Unreadable(_, _) => Some(SelectionNameClass::Unreadable),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InventorySurfaceBase {
    provider: PinnedTimingKey,
    table_file_offset: u64,
    kind: InventorySurfaceKind,
    name: PrivateSelectionName,
    version: SelectionVersionClass,
    flags: u64,
    /// Address-free source identity for offline surfaces. Scan surfaces use
    /// `None`; a manifest ordinal and surface index cannot collide with a
    /// different accepted manifest.
    manifest_identity: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InventorySurfaceKey {
    base: InventorySurfaceBase,
    duplicate: u16,
}

/// One snapshotted attached endpoint a global detach may retire: the
/// committed original index, endpoint key, module ids and the endpoint's
/// stable identity (for distinct slot counting across re-pins).
struct RetireEntry {
    index: u32,
    key: plan::AttachKey,
    modules: BTreeSet<plan::ModuleId>,
    endpoint: crate::discovery::coverage_retire::RetiredEndpoint,
}

/// The live attached cover a global detach is about to retire: one entry
/// per session-proven attached committed slot (original index, endpoint
/// key and module ids), the proposed replacement attempts kept separately
/// by original index, plus the detach-decision instant. Keys and module
/// ids always read from the committed plan: a same-index rebuild can reuse
/// the endpoint with a different stable module id, and the window must
/// attribute to the retired owner, not the proposal. Each open point
/// aggregates the entries its outcome covers (pending: all; early: minus
/// the planned new keys and the replace attempts; follow-up: only the
/// original endpoints whose replace attempt stranded), so no endpoint
/// files twice within one apply.
struct CoverageRetireSnapshot {
    attached: Vec<RetireEntry>,
    replace_attempts: BTreeSet<u32>,
    start_ns: u64,
    /// Modules whose every retiring mapper provably exited (the
    /// conservative replay's exit proof); empty without one.
    exit_proven: BTreeSet<plan::ModuleId>,
    /// Modules a scan the candidate keeps still maps: a mapper remains.
    remaining: BTreeSet<plan::ModuleId>,
}

impl CoverageRetireSnapshot {
    /// The original endpoints the caller's outcome covers.
    fn cover(
        &self,
        mut keep: impl FnMut(u32, &plan::AttachKey) -> bool,
    ) -> impl Iterator<Item = &RetireEntry> {
        self.attached
            .iter()
            .filter(move |entry| keep(entry.index, &entry.key))
    }

    /// A retire loses nothing only when every module of the endpoint
    /// had all its retiring mappers proven exited and the candidate
    /// keeps no mapper of it: no process can call into it until a
    /// mapper is seen again.
    fn zero_mapper_proven(&self, entry: &RetireEntry) -> bool {
        !entry.modules.is_empty()
            && entry
                .modules
                .iter()
                .all(|module| self.exit_proven.contains(module) && !self.remaining.contains(module))
    }
}

#[derive(Debug, Clone, Copy)]
struct CgroupAdmission {
    pid: u32,
    admitted_ns: u64,
    closed_ns: Option<u64>,
}

impl CgroupAdmission {
    fn covers(self, hook_ts_ns: u64, pid: u32) -> bool {
        self.pid == pid
            && hook_ts_ns >= self.admitted_ns
            && self
                .closed_ns
                .is_none_or(|closed_ns| hook_ts_ns <= closed_ns)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LiveInventoryMatch {
    surface: InventorySurfaceKey,
    name_agrees: bool,
    version_agrees: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveSelectionTuple {
    module: plan::ModuleId,
    request: SelectionRequest,
    rv: u64,
    result: Option<SelectionRequest>,
    inventory_matches: Vec<LiveInventoryMatch>,
    authority: SelectionAuthority,
    count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SelectionClaimKey {
    binding_id: u64,
    view: ProcessViewId,
    context: u16,
    hook_owner: PinnedObjectId,
    provider: PinnedTimingKey,
    selected_object: PinnedObjectId,
    table_file_offset: u64,
    version: SelectionVersionClass,
    flags: u64,
    name: &'static str,
    file_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectionClaim {
    target: plan::AttachKey,
    /// Diagnostic only; never part of selection identity.
    object_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SelectionTableKey {
    view: ProcessViewId,
    provider: PinnedTimingKey,
    version: SelectionVersionClass,
    flags: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectionTableFact {
    object: PinnedObjectId,
    file_offset: u64,
    targets: Vec<plan::SelectionTableTarget>,
}

#[derive(Debug, Clone)]
struct ManifestSelectionAdmission {
    source: (u32, u8),
    targets: Vec<plan::SelectionTableTarget>,
}

type SelectionClaims = BTreeMap<SelectionClaimKey, SelectionClaim>;
type SelectionTables = BTreeMap<SelectionTableKey, SelectionTableFact>;
type ProposedSelectionClaim = (SelectionClaims, SelectionTables, PendingSelectionAdmission);

#[derive(Debug, Clone)]
struct PendingSelectionAdmission {
    key: SelectionTableKey,
    table: SelectionTableFact,
    previous_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    previous_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
}

fn selection_name_class(class: u8) -> Option<SelectionNameClass> {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => Some(SelectionNameClass::ExactStandard),
        DISCOVERY_NAME_OTHER => Some(SelectionNameClass::Other),
        DISCOVERY_NAME_NULL => Some(SelectionNameClass::Null),
        DISCOVERY_NAME_UNREADABLE => Some(SelectionNameClass::Unreadable),
        _ => None,
    }
}

fn selection_version_class(class: u8) -> Option<SelectionVersionClass> {
    match class {
        DISCOVERY_VERSION_NULL => Some(SelectionVersionClass::Null),
        DISCOVERY_VERSION_UNREADABLE => Some(SelectionVersionClass::Unreadable),
        DISCOVERY_VERSION_V2_40 => Some(SelectionVersionClass::V2_40),
        DISCOVERY_VERSION_V3_0 => Some(SelectionVersionClass::V3_0),
        DISCOVERY_VERSION_V3_1 => Some(SelectionVersionClass::V3_1),
        DISCOVERY_VERSION_V3_2 => Some(SelectionVersionClass::V3_2),
        DISCOVERY_VERSION_OTHER => Some(SelectionVersionClass::Other),
        _ => None,
    }
}

fn inventory_version_class(version: (u8, u8)) -> SelectionVersionClass {
    match version {
        (2, 40) => SelectionVersionClass::V2_40,
        (3, 0) => SelectionVersionClass::V3_0,
        (3, 1) => SelectionVersionClass::V3_1,
        (3, 2) => SelectionVersionClass::V3_2,
        _ => SelectionVersionClass::Other,
    }
}

fn private_selection_name(
    interface: &ScannedInterface,
    view: ProcessViewId,
) -> PrivateSelectionName {
    match interface.name_class {
        "exact_standard" => PrivateSelectionName::ExactStandard,
        "other" => interface.name_private.clone().map_or_else(
            || PrivateSelectionName::OtherUnmergeable(view, interface.index),
            PrivateSelectionName::Other,
        ),
        "null" => PrivateSelectionName::Null,
        _ => PrivateSelectionName::Unreadable(view, interface.index),
    }
}

fn manifest_inventory_surface_key(
    provider: PinnedTimingKey,
    manifest: u32,
    index: usize,
    surface: &p11scope_manifest::manifest::SurfaceRecord,
) -> Option<InventorySurfaceKey> {
    let index = u32::try_from(index).ok()?;
    let (kind, name, flags) = match &surface.source {
        SurfaceSource::LegacyFunctionList => (
            InventorySurfaceKind::Legacy,
            PrivateSelectionName::Legacy,
            0,
        ),
        SurfaceSource::Interface {
            classification,
            flags,
            ..
        } => (
            InventorySurfaceKind::Interface,
            match classification {
                p11scope_manifest::manifest::InterfaceClassification::ExactStandard => {
                    PrivateSelectionName::ExactStandard
                }
                p11scope_manifest::manifest::InterfaceClassification::CorroboratedStandardPrefix => {
                    PrivateSelectionName::Other(Vec::new())
                }
            },
            *flags,
        ),
    };
    Some(InventorySurfaceKey {
        base: InventorySurfaceBase {
            provider,
            table_file_offset: index as u64,
            kind,
            name,
            version: surface
                .version
                .map_or(SelectionVersionClass::Other, |version| {
                    inventory_version_class((version.major, version.minor))
                }),
            flags,
            manifest_identity: Some((manifest, index)),
        },
        duplicate: 0,
    })
}

fn readable_name(class: SelectionNameClass) -> bool {
    !matches!(
        class,
        SelectionNameClass::Null | SelectionNameClass::Unreadable
    )
}

fn readable_version(class: SelectionVersionClass) -> bool {
    !matches!(
        class,
        SelectionVersionClass::Null | SelectionVersionClass::Unreadable
    )
}

fn insert_selection_loss(history: &mut CaptureHistory, reason: &str) {
    insert_selection_loss_for(history, "live interface selection", reason);
}

fn insert_selection_loss_for(history: &mut CaptureHistory, subject: &str, reason: &str) {
    let skipped = Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    history
        .losses
        .entry((skipped.subject.clone(), skipped.reason.clone()))
        .or_insert(skipped);
}

const OFFLINE_SELECTION_LOSS_REASON: &str =
    "offline interface selection helper reported incomplete evidence";

fn canonical_inventory_keys(mut bases: Vec<InventorySurfaceBase>) -> Vec<InventorySurfaceKey> {
    bases.sort();
    let mut prior = None;
    let mut duplicate = 0u16;
    bases
        .into_iter()
        .map(|base| {
            if prior.as_ref() == Some(&base) {
                duplicate = duplicate.saturating_add(1);
            } else {
                duplicate = 0;
            }
            prior = Some(base.clone());
            InventorySurfaceKey { base, duplicate }
        })
        .collect()
}

fn admit_inventory_keys(
    history: &mut CaptureHistory,
    keys: Vec<InventorySurfaceKey>,
) -> Vec<InventorySurfaceKey> {
    let new_surfaces = keys
        .iter()
        .filter(|key| !history.selection_surfaces.contains(*key))
        .count();
    let admit_all = history
        .selection_surfaces
        .len()
        .checked_add(new_surfaces)
        .is_some_and(|total| total <= MAX_LIVE_SELECTION_SURFACES);
    if admit_all {
        history.selection_surfaces.extend(keys.iter().cloned());
    } else {
        history.selection_truncated = true;
        insert_selection_loss(
            history,
            "the bounded selection surface inventory was truncated",
        );
    }
    keys.into_iter()
        .filter(|key| history.selection_surfaces.contains(key))
        .collect()
}

fn stable_selection_mapping(before: Option<&MapEntry>, after: Option<&MapEntry>) -> bool {
    before == after
}

/// Bracket one returned table address with two complete map snapshots. The
/// callbacks are deliberately tiny so tests can prove the ordering without a
/// racy live remap: the output is read from snapshot A, then snapshot B closes
/// the attempt, and only then are generation and pin stability consulted.
fn selection_mapping_bracket(
    table_ptr: u64,
    mut read_maps: impl FnMut() -> Result<Vec<MapEntry>, ()>,
    mut view_same: impl FnMut() -> bool,
    mut pin_same: impl FnMut() -> bool,
) -> Result<(Option<MapEntry>, Resolved), ()> {
    let maps_a = read_maps()?;
    let index_a = MapIndex::new(&maps_a).map_err(|_| ())?;
    let mapping_a = index_a.containing(table_ptr).cloned();
    let resolved_a = index_a.resolve(table_ptr);
    let maps_b = read_maps()?;
    let index_b = MapIndex::new(&maps_b).map_err(|_| ())?;
    let mapping_same = stable_selection_mapping(mapping_a.as_ref(), index_b.containing(table_ptr));
    let view_same = view_same();
    let pin_same = pin_same();
    if !mapping_same || !view_same || !pin_same {
        return Err(());
    }
    Ok((mapping_a, resolved_a))
}

fn selection_table_key(claim: &SelectionClaimKey) -> SelectionTableKey {
    SelectionTableKey {
        view: claim.view,
        provider: claim.provider.clone(),
        version: claim.version,
        flags: claim.flags,
    }
}

fn canonical_selection_targets(
    entries: impl IntoIterator<Item = (SelectionClaimKey, SelectionClaim)>,
) -> Vec<plan::SelectionTableTarget> {
    let mut targets = BTreeMap::<(PinnedObjectId, u64, &'static str), String>::new();
    for (key, claim) in entries {
        let target = claim.target;
        let target_key = (target.object, target.file_offset, key.name);
        targets
            .entry(target_key)
            .and_modify(|path| {
                if claim.object_path < *path {
                    *path = claim.object_path.clone();
                }
            })
            .or_insert(claim.object_path);
    }
    targets
        .into_iter()
        .map(|((object, file_offset, name), object_path)| {
            plan::SelectionTableTarget::provider_local(object, object_path, file_offset, name)
        })
        .collect()
}

fn same_selection_target_set(
    left: &[plan::SelectionTableTarget],
    right: &[plan::SelectionTableTarget],
) -> bool {
    let identity = |target: &plan::SelectionTableTarget| {
        (
            target.object,
            target.file_offset,
            target.name,
            target.ordinal,
        )
    };
    let mut left = left.iter().map(identity).collect::<Vec<_>>();
    let mut right = right.iter().map(identity).collect::<Vec<_>>();
    left.sort();
    right.sort();
    left == right
}

/// Drops ambiguous selection claims before rebuilding their table facts. One
/// semantic key is intentionally one physical table: a second offset or a
/// changed complete target set is factual loss, never a union of authorities.
fn prune_selection_table_conflicts(
    claims: &mut BTreeMap<SelectionClaimKey, SelectionClaim>,
) -> BTreeSet<SelectionTableKey> {
    type ClaimEntries = Vec<(SelectionClaimKey, SelectionClaim)>;
    type ClaimsByBinding = BTreeMap<(u64, PinnedObjectId, u64), ClaimEntries>;
    let mut groups: BTreeMap<SelectionTableKey, ClaimsByBinding> = BTreeMap::new();
    for (key, claim) in claims.iter() {
        groups
            .entry(selection_table_key(key))
            .or_default()
            .entry((key.table_file_offset, key.hook_owner, key.binding_id))
            .or_default()
            .push((key.clone(), claim.clone()));
    }
    let mut remove = BTreeSet::new();
    let mut conflicts = BTreeSet::new();
    for (semantic, by_binding) in groups {
        let mut known: Option<(u64, PinnedObjectId, Vec<plan::SelectionTableTarget>)> = None;
        let mut conflict = false;
        for ((table_file_offset, hook_owner, _), entries) in by_binding {
            let targets = canonical_selection_targets(entries);
            if let Some((known_offset, known_owner, known_targets)) = &known {
                if *known_offset != table_file_offset
                    || *known_owner != hook_owner
                    || !same_selection_target_set(known_targets, &targets)
                {
                    conflict = true;
                    break;
                }
            } else {
                known = Some((table_file_offset, hook_owner, targets));
            }
        }
        if conflict {
            remove.extend(
                claims
                    .keys()
                    .filter(|claim| selection_table_key(claim) == semantic)
                    .cloned(),
            );
            conflicts.insert(semantic);
        }
    }
    for key in remove {
        claims.remove(&key);
    }
    conflicts
}

fn selection_tables_from_claims(
    claims: &BTreeMap<SelectionClaimKey, SelectionClaim>,
) -> BTreeMap<SelectionTableKey, SelectionTableFact> {
    let mut grouped: BTreeMap<SelectionTableKey, Vec<(SelectionClaimKey, SelectionClaim)>> =
        BTreeMap::new();
    for (key, claim) in claims {
        grouped
            .entry(selection_table_key(key))
            .or_default()
            .push((key.clone(), claim.clone()));
    }
    grouped
        .into_iter()
        .filter_map(|(key, entries)| {
            let first = entries.first()?.0.clone();
            Some((
                key,
                SelectionTableFact {
                    object: first.hook_owner,
                    file_offset: first.table_file_offset,
                    targets: canonical_selection_targets(entries),
                },
            ))
        })
        .collect()
}

fn prune_selection_inventory(history: &mut CaptureHistory, live_views: &BTreeSet<ProcessViewId>) {
    history
        .selection_inventory
        .retain(|table, _| live_views.contains(&table.view));
}

pub(crate) fn capture_manifest_object_key(
    manifest: &Manifest,
    object: u32,
) -> Option<(ObjectKey, &str)> {
    let object = manifest.objects.iter().find(|record| record.id == object)?;
    let provenance = &manifest.provenance_objects[plan::provenance_of(manifest, object)?];
    Some((
        ObjectKey {
            device: Device {
                major: provenance.device_major,
                minor: provenance.device_minor,
            },
            inode: provenance.inode,
        },
        &object.path,
    ))
}

/// The resolutions a manifest's corroboration compares with the scan. A
/// getter-only manifest's targets are its getters. Beside a walked surface
/// a getter's code is not a table entry, so it stays out of the exact
/// walked set (it would manufacture a Conflict).
pub(crate) fn manifest_target_resolutions(m: &Manifest) -> Vec<&Resolution> {
    let getters = if crate::manifest_input::is_getter_only(m) {
        &m.getters[..]
    } else {
        &[]
    };
    m.surfaces
        .iter()
        .flat_map(|surface| &surface.functions)
        .map(|function| &function.resolution)
        .chain(getters.iter().map(|getter| &getter.resolution))
        .collect()
}

/// Whether any accepted manifest names getters (see
/// [`Engine::getter_manifest_active`]).
pub(crate) fn manifests_name_getters(manifests: &[Manifest]) -> bool {
    manifests
        .iter()
        .any(|manifest| !manifest.getters.is_empty())
}

/// Whether `manifest` locates a `C_GetInterface` getter inside exactly
/// `object`: the export fact belongs to the getter's own resolved object,
/// never to a provider whose getter lives elsewhere.
fn locates_interface_getter_in(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    object: PinnedObjectId,
) -> bool {
    manifest.getters.iter().any(|getter| {
        getter.name == "C_GetInterface"
            && matches!(getter.resolution, Resolution::Resolved { object: id, .. }
                if capture_manifest_object_key(manifest, id)
                    .and_then(|(key, path)| pinned.id_for_manifest(key, path))
                    == Some(object))
    })
}

fn manifest_module_object(manifest: &Manifest, pinned: &PinnedObjects) -> Option<PinnedObjectId> {
    let module = manifest
        .objects
        .iter()
        .find(|object| object.path == manifest.module_path)?;
    let (key, path) = capture_manifest_object_key(manifest, module.id)?;
    pinned.id_for_manifest(key, path)
}

/// The reachable count-only claims, before slot admission. Shared with the
/// semantic completeness check; these never authorize argument decoding.
pub(crate) fn manifest_selection_targets<'a>(
    manifest: &'a Manifest,
    pinned: &'a PinnedObjects,
) -> impl Iterator<Item = (u8, Vec<plan::SelectionTableTarget>)> + 'a {
    let provider = manifest_module_object(manifest, pinned);
    let reachable: BTreeSet<_> = manifest
        .selection_evidence
        .queries
        .iter()
        .filter(|query| matches!(query.authority, SelectionAuthority::SelectionCountOnly))
        .filter_map(|query| query.selection_table)
        .collect();
    manifest
        .selection_evidence
        .tables
        .iter()
        .filter(move |table| reachable.contains(&table.id))
        .map(move |table| {
            let Some(provider) = provider else {
                return (table.id, Vec::new());
            };
            let name_authorized =
                crate::manifest_input::selection_table_name_authorized(manifest, table.id);
            let mut targets = Vec::new();
            for (ordinal, function) in table.functions.iter().enumerate() {
                let Resolution::Resolved {
                    object,
                    file_offset,
                } = function.resolution
                else {
                    continue;
                };
                let Some((key, path)) = capture_manifest_object_key(manifest, object) else {
                    continue;
                };
                let Some(object) = pinned.id_for_manifest(key, path) else {
                    continue;
                };
                let Some(canonical_name) = pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
                    .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
                    .find(|field| field.name == function.name)
                    .map(|field| field.name)
                else {
                    continue;
                };
                let Ok(ordinal) = u16::try_from(ordinal) else {
                    continue;
                };
                let name = if name_authorized {
                    canonical_name
                } else {
                    plan::UNKNOWN_FUNCTION_NAME
                };
                if let Some(target) = plan::SelectionTableTarget::from_pinned(
                    provider,
                    object,
                    path.into(),
                    file_offset,
                    name,
                    ordinal,
                    pinned,
                ) {
                    targets.push(target);
                }
            }
            (table.id, targets)
        })
}

fn lower_manifest_selection_tables(
    plan: &mut plan::AttachPlan,
    allocated: &plan::AttachPlan,
    manifests: &[Manifest],
    manifest_ordinals: &[u32],
    pinned: &PinnedObjects,
) -> (Vec<ManifestSelectionAdmission>, Vec<String>) {
    let mut admissions = Vec::new();
    let mut refused = Vec::new();
    for (manifest, ordinal) in manifests.iter().zip(manifest_ordinals) {
        let Some(provider) = manifest_module_object(manifest, pinned) else {
            continue;
        };
        let Some(module) = plan
            .modules
            .iter()
            .find(|module| module.object == provider)
            .map(|module| module.id)
        else {
            continue;
        };
        for (table, targets) in manifest_selection_targets(manifest, pinned) {
            match plan.add_selection_table(allocated, module, targets.clone()) {
                Ok(()) => admissions.push(ManifestSelectionAdmission {
                    source: (*ordinal, table),
                    targets,
                }),
                Err(reason) => refused.push(reason),
            }
        }
    }
    (admissions, refused)
}

fn manifest_acquisition_label(acquisition: &Acquisition) -> String {
    match acquisition {
        Acquisition::Ok => "ok".into(),
        Acquisition::Absent => "absent".into(),
        Acquisition::Empty => "empty".into(),
        Acquisition::Error { detail } => format!("error: {detail}"),
    }
}

/// The exact target a manifest function resolves to, in the identity the scan
/// records its decoded entries under. `None` for every record the scan cannot
/// have decoded the same target for: an unresolved pointer, or an object with
/// no comparable pinned identity — the cases `manifest_function_skip` reports.
fn manifest_function_target(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    resolution: &Resolution,
) -> Option<(PinnedTimingKey, u64)> {
    let Resolution::Resolved {
        object,
        file_offset,
    } = resolution
    else {
        return None;
    };
    let (key, path) = capture_manifest_object_key(manifest, *object)?;
    let id = pinned.id_for_manifest(key, path)?;
    Some((pinned.owned_timing_key(id)?, *file_offset))
}

fn manifest_function_skip(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    name: &str,
    resolution: &Resolution,
) -> Option<Skipped> {
    let reason = match resolution {
        Resolution::Resolved { object, .. } => {
            let Some((key, path)) = capture_manifest_object_key(manifest, *object) else {
                return Some(Skipped {
                    subject: name.into(),
                    reason: if manifest.objects.iter().any(|record| record.id == *object) {
                        format!("object id {object} has no provenance record")
                    } else {
                        format!("object id {object} missing from manifest")
                    },
                });
            };
            if pinned.id_for_manifest(key, path).is_some() {
                return None;
            }
            format!("object id {object} has no comparable pinned identity")
        }
        Resolution::NullPointer => "null pointer".into(),
        Resolution::NonFileBacked => "non-file-backed".into(),
        Resolution::Unmapped => "unmapped".into(),
        Resolution::UnusableFile { reason, .. } => reason.clone(),
    };
    Some(Skipped {
        subject: name.into(),
        reason,
    })
}

impl CaptureFacts {
    fn can_record_selection(&self, tuple: &LiveSelectionTuple) -> bool {
        let selections = &self.visible_history().selections;
        selections.iter().any(|known| {
            known.module == tuple.module
                && known.request == tuple.request
                && known.rv == tuple.rv
                && known.result == tuple.result
                && known.inventory_matches == tuple.inventory_matches
                && known.authority == tuple.authority
        }) || selections.len() < MAX_LIVE_SELECTION_TUPLES
    }

    fn can_record_selection_claim(&self, tuple: &LiveSelectionTuple) -> bool {
        self.can_record_selection(&LiveSelectionTuple {
            authority: SelectionAuthority::SelectionCountOnly,
            ..tuple.clone()
        })
    }

    fn begin_stage(&mut self) -> Result<()> {
        if self.staged.is_some() {
            bail!("capture-fact transaction is already active");
        }
        self.staged = Some(self.history.clone());
        self.staged_omissions = Some(self.pin_omission_windows.clone());
        Ok(())
    }

    fn commit_stage(&mut self) -> Result<()> {
        self.history = self
            .staged
            .take()
            .ok_or_else(|| anyhow!("capture-fact transaction is not active"))?;
        self.staged_omissions = None;
        Ok(())
    }

    fn rollback_stage(&mut self) {
        self.staged = None;
        // Windows ride the same transaction as their skips: a failed
        // attempt's windows vanish with its staged history, and any
        // rejoin or loss-latch observation its staged merges made is
        // voided with them. Restore files fresh windows after this.
        if let Some(saved) = self.staged_omissions.clone() {
            self.pin_omission_windows = saved;
        }
    }

    fn visible_history(&self) -> &CaptureHistory {
        self.staged.as_ref().unwrap_or(&self.history)
    }

    fn visible_history_mut(&mut self) -> &mut CaptureHistory {
        self.staged.as_mut().unwrap_or(&mut self.history)
    }

    fn replace_visible_history(&mut self, history: CaptureHistory) {
        if self.staged.is_some() {
            self.staged = Some(history);
        } else {
            self.history = history;
        }
    }

    /// Retains only the finite, address-free selection tuple. Returns true
    /// when either the tuple or its exact alias set exceeded the capture bound.
    fn record_selection(&mut self, tuple: LiveSelectionTuple, matches_truncated: bool) -> bool {
        record_selection_in(self.visible_history_mut(), tuple, matches_truncated)
    }
}

fn record_selection_in(
    history: &mut CaptureHistory,
    mut tuple: LiveSelectionTuple,
    matches_truncated: bool,
) -> bool {
    let was_truncated = history.selection_truncated;
    let existing = history.selections.iter_mut().find(|known| {
        known.module == tuple.module
            && known.request == tuple.request
            && known.rv == tuple.rv
            && known.result == tuple.result
            && known.inventory_matches == tuple.inventory_matches
            && known.authority == tuple.authority
    });
    if let Some(existing) = existing {
        existing.count = existing.count.saturating_add(1);
    } else if history.selections.len() < MAX_LIVE_SELECTION_TUPLES {
        tuple.count = 1;
        history.selections.push(tuple);
    } else {
        history.selection_truncated = true;
    }
    history.selection_truncated |= matches_truncated;
    if history.selection_truncated && !was_truncated {
        insert_selection_loss(history, "the bounded selection evidence was truncated");
    }
    !was_truncated && history.selection_truncated
}

/// One active slot whose owners vanished before stable-ID binding: the
/// provider exited between the scan and the bind, so its module is gone
/// from the candidate while the slot is still active. `dropped` slots had
/// no surviving owner and were deactivated; pruned slots kept their
/// surviving owners. Retired history never reports here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotBindingLoss {
    slot: u32,
    dropped: bool,
}

fn slot_binding_loss_skip(loss: &SlotBindingLoss) -> Skipped {
    if loss.dropped {
        Skipped {
            subject: "discovery plan binding".into(),
            reason: format!(
                "slot {} dropped: its provider exited before binding; calls through it are not counted",
                loss.slot
            ),
        }
    } else {
        Skipped {
            subject: "discovery plan binding".into(),
            reason: format!(
                "slot {} lost a vanished provider owner; calls remain counted under survivors",
                loss.slot
            ),
        }
    }
}

impl CaptureFacts {
    fn record_selection_loss(&mut self, reason: &str) {
        insert_selection_loss(self.visible_history_mut(), reason);
    }

    /// Observes heals for open omission windows against committed
    /// plan and pins: records the first post-omission pinning of each
    /// baseline identity (file-bound timing match: any pin whose full
    /// opened identity equals the baseline, under whatever object id a
    /// remint or rebuild minted — numeric ids are never consulted, so
    /// id reuse cannot settle a window), refreshes the last-seen entry
    /// set while the row is still planned, latches any loss-surface
    /// drift, and latches any module re-key. Runs at live commits
    /// (`finalize_candidate`, after the canonical swap), projection
    /// merges over committed state, and once more at settle, so the
    /// final committed state is always observed. Never at candidate
    /// construction (the candidate store is uncommitted: refused,
    /// deferred or trial candidates must leave no positive proof),
    /// initial build (no window can predate the first merge), or start
    /// rollback (the restored state is previously-swept state, and
    /// failed-attempt windows are voided by the rollback itself).
    fn observe_pin_rejoins(&mut self, plan: &plan::AttachPlan, pinned: &PinnedObjects) {
        if self.pin_omission_windows.is_empty() {
            return;
        }
        let now = crate::attach::monotonic_ns().unwrap_or(0);
        // Direct field read (not `visible_history()`): disjoint from the
        // windows below, so both borrows coexist.
        let history = self.staged.as_ref().unwrap_or(&self.history);
        for window in &mut self.pin_omission_windows {
            if let Some(module) = plan
                .modules
                .iter()
                .find(|module| module.id == window.provenance.module_id)
            {
                let entries_now: BTreeSet<(String, String)> = module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect();
                if entries_now != window.entries_skipped {
                    window.loss_moved = true;
                }
                window.last_seen_entries_skipped = entries_now;
                if window.provenance.key.is_some_and(|key| module.key != key) {
                    window.key_stable = false;
                }
            }
            // Sticky surfaces are always observable (retirement cannot
            // withdraw them): any drift from the filing snapshot latches.
            let skips_now: BTreeMap<DecodedOccurrence, Skipped> = history
                .skips
                .iter()
                .filter(|(occurrence, _)| occurrence.module() == window.provenance.module_id)
                .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
                .collect();
            if skips_now != window.history_skips {
                window.loss_moved = true;
            }
            if history.refusals.get(&window.provenance.module_id) != window.refusal.as_ref() {
                window.loss_moved = true;
            }
            if history.lowerings.get(&window.provenance.module_id) != window.lowering.as_ref() {
                window.loss_moved = true;
            }
            match &window.baseline {
                OmissionBaseline::Unprovable => {}
                OmissionBaseline::Identity(identity) => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, identity, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                }
                OmissionBaseline::DroppedSlot { slot, module } => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, slot, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                    let (module_rejoin, module_diverged) =
                        observe_baseline_identity(pinned, module, now);
                    if window.module_rejoined.is_none() {
                        window.module_rejoined = module_rejoin;
                    }
                    window.identity_diverged |= module_diverged;
                }
            }
        }
    }
}

/// Observes one baseline identity against `pinned`: the full opened
/// identity of any pin equal to `baseline`, if one is pinned now, plus
/// whether any pin names the baseline file's maps key with a different
/// identity (the file diverged mid-window). File-bound: object ids are
/// never consulted, so a remint or rebuild that mints a fresh id for
/// the same file still matches, and a different file under a reused id
/// cannot. Mount ids compare only within their boundary (a resolved id
/// never equals an unresolvable zero): straddling fails closed.
fn observe_baseline_identity(
    pinned: &PinnedObjects,
    baseline: &PinnedTimingKey,
    now: u64,
) -> (Option<PinRejoin>, bool) {
    let mut rejoin = None;
    let mut diverged = false;
    for summary in pinned.pinned() {
        let Some(timing) = pinned.owned_timing_key(summary.id) else {
            continue;
        };
        if timing == *baseline {
            if rejoin.is_none() {
                rejoin = Some(PinRejoin { ns: now, timing });
            }
        } else if timing.maps_key() == baseline.maps_key() {
            diverged = true;
        }
    }
    (rejoin, diverged)
}

impl CaptureFacts {
    /// Records one filed pin-omission gap's window: resolves the
    /// identity baseline and snapshots the module's loss surfaces from
    /// the committing plan plus the visible history. First filing wins
    /// per (history key, object, slot): a re-filed omission keeps its
    /// earliest window (the longest and strictest), while a second
    /// object sharing the path records separately, so their shared
    /// history entry settles only when every object proves out.
    ///
    /// `pin_baseline` is the same-generation live pin timing the filing
    /// site holds, if any (S4/S5: the committed pin; dropped-slot: the
    /// live slot pin): same-generation object lookups are exact, so it
    /// is used directly. Module windows without one resolve through the
    /// stable module registry (S1/S2/S3); orphan slots without one are
    /// unprovable.
    fn record_pin_omission(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: &Skipped,
        pin_baseline: Option<PinnedTimingKey>,
        dropped_slot: bool,
    ) {
        let history_key = scan_gap_key(skip);
        if self.pin_omission_windows.iter().any(|known| {
            known.history_key == history_key
                && known.provenance.object == provenance.object
                && known.provenance.slot_index == provenance.slot_index
        }) {
            return;
        }
        let baseline = if dropped_slot {
            match (
                pin_baseline,
                self.module_keys.get(&provenance.module_id).cloned(),
            ) {
                (Some(slot), Some(module)) => OmissionBaseline::DroppedSlot { slot, module },
                _ => OmissionBaseline::Unprovable,
            }
        } else if provenance.slot_index.is_some() {
            // Orphan slot: only a same-generation live pin proves the
            // file; the module registry never names slots.
            match pin_baseline {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        } else if let Some(identity) = pin_baseline {
            // S4: the committed pin is the freshest pre-omission
            // observation of the file.
            OmissionBaseline::Identity(identity)
        } else {
            // S1/S2/S3-module: the stable module registry's first-seen
            // key. Stable ids are bijective with timing keys
            // (`resolve_module_id` bails on conflict; ids are never
            // reused for another file), so the lookup cannot name the
            // wrong file — at worst a stale one, which fails closed
            // (the rejoin must equal it exactly).
            match self.module_keys.get(&provenance.module_id).cloned() {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        };
        let history = self.visible_history();
        let entries_skipped: BTreeSet<(String, String)> = plan
            .modules
            .iter()
            .find(|module| module.id == provenance.module_id)
            .map(|module| {
                module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let history_skips: BTreeMap<DecodedOccurrence, Skipped> = history
            .skips
            .iter()
            .filter(|(occurrence, _)| occurrence.module() == provenance.module_id)
            .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
            .collect();
        let refusal = history.refusals.get(&provenance.module_id).cloned();
        let lowering = history.lowerings.get(&provenance.module_id).cloned();
        self.pin_omission_windows.push(PinOmissionWindow {
            provenance,
            history_key,
            omitted_ns: crate::attach::monotonic_ns().unwrap_or(0),
            baseline,
            entries_skipped: entries_skipped.clone(),
            history_skips,
            refusal,
            lowering,
            loss_moved: false,
            identity_diverged: false,
            rejoined: None,
            module_rejoined: None,
            last_seen_entries_skipped: entries_skipped,
            key_stable: true,
        });
    }

    /// Files one live-candidate omission gap: records its settlement
    /// window and stages the skip. Single filing point for all
    /// live-candidate omission sites, so recording can never drift from
    /// filing between the module and slot loops. `pin_baseline` is the
    /// committed pin timing the Engine site holds (S4/S5).
    fn file_pin_omission_gap(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: Skipped,
        gaps: &mut Vec<Skipped>,
        pin_baseline: Option<PinnedTimingKey>,
    ) {
        self.record_pin_omission(plan, provenance, &skip, pin_baseline, false);
        gaps.push(skip);
    }

    fn invalidate_discovery_proofs(
        &mut self,
        modules: impl IntoIterator<Item = plan::ModuleId>,
        fallbacks: impl IntoIterator<Item = (u32, u32)>,
    ) {
        let mut history = self.visible_history().clone();
        for module in modules {
            let was_corroborated = history
                .modules
                .get(&module)
                .is_some_and(|snapshot| snapshot.corroborated);
            // Revoking a *derived* corroboration is exactly dropping its
            // subtraction: the module is a manifest module the plan reports as
            // uncorroborated, so the latched base already counts it. Only a
            // proof the base never counted — one the plan itself called
            // corroborated — becomes a new gap.
            let derived = history.recorroborated.remove(&module).is_some();
            if history.corroboration_tombstones.insert(module) && was_corroborated && !derived {
                history.uncorroborated_tombstones =
                    history.uncorroborated_tombstones.saturating_add(1);
            }
            if let Some(snapshot) = history.modules.get_mut(&module) {
                snapshot.corroborated = false;
                snapshot.corroboration = vec!["uncorroborated"];
            }
        }
        for fallback in fallbacks {
            history.fallback_tombstones.insert(fallback);
            history.fallbacks.remove(&fallback);
        }
        self.replace_visible_history(history);
    }

    fn resolve_module_id(&mut self, key: &PinnedTimingKey) -> Result<plan::ModuleId> {
        if let Some(id) = self.module_ids.get(key).copied() {
            if self.module_keys.get(&id) != Some(key) {
                bail!("capture module identity registry is not bijective");
            }
            return Ok(id);
        }
        let id = plan::ModuleId(self.next_module_id);
        let next = self
            .next_module_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("capture module ID space exhausted"))?;
        if self.module_keys.contains_key(&id) {
            bail!("capture module ID {id:?} was already allocated");
        }
        self.module_ids.insert(key.clone(), id);
        self.module_keys.insert(id, key.clone());
        self.next_module_id = next;
        Ok(id)
    }

    fn bind_plan_module_ids(
        &mut self,
        candidate: &mut plan::AttachPlan,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> Result<Vec<SlotBindingLoss>> {
        let mut stable_by_object = BTreeMap::new();
        for object in modules
            .iter()
            .map(|module| module.object)
            .chain(
                manifests
                    .iter()
                    .filter_map(|manifest| manifest_module_object(manifest, pinned)),
            )
            .chain(candidate.modules.iter().map(|module| module.object))
        {
            let key = pinned.owned_timing_key(object).ok_or_else(|| {
                anyhow!("provider object {object:?} has no exact opened identity")
            })?;
            let id = self.resolve_module_id(&key)?;
            if stable_by_object
                .insert(object, id)
                .is_some_and(|known| known != id)
            {
                bail!("provider object {object:?} resolved to unequal stable module IDs");
            }
        }

        let mut remap = BTreeMap::new();
        let mut stable_ids = BTreeSet::new();
        for module in &candidate.modules {
            let stable = stable_by_object[&module.object];
            if remap
                .insert(module.id, stable)
                .is_some_and(|known| known != stable)
            {
                bail!(
                    "candidate module ID {:?} names unequal providers",
                    module.id
                );
            }
            if !stable_ids.insert(stable) {
                bail!("candidate contains the same exact provider more than once");
            }
        }
        let mut losses = Vec::new();
        let mut remapped_slots = Vec::with_capacity(candidate.slots.len());
        for slot in &candidate.slots {
            if !candidate.is_active(slot.index) {
                remapped_slots.push(slot.clone());
                continue;
            }
            let mut remapped = Vec::with_capacity(slot.module_ids.len());
            let mut has_unknown = false;
            for id in &slot.module_ids {
                match remap.get(id).copied() {
                    Some(stable) => remapped.push(stable),
                    None => has_unknown = true,
                }
            }
            if !has_unknown {
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            } else if remapped.is_empty() {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: true,
                });
                remapped_slots.push(slot.clone());
            } else {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: false,
                });
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            }
        }
        candidate.rebind_module_ids(remapped_slots, &remap);
        for module in &mut candidate.modules {
            module.id = remap[&module.id];
        }
        for loss in &losses {
            if loss.dropped {
                candidate.deactivate(loss.slot);
            }
        }
        Ok(losses)
    }

    fn module_id_for_object(
        &self,
        pinned: &PinnedObjects,
        object: PinnedObjectId,
    ) -> Result<plan::ModuleId> {
        let key = pinned
            .owned_timing_key(object)
            .ok_or_else(|| anyhow!("provider object {object:?} has no exact opened identity"))?;
        self.module_ids
            .get(&key)
            .copied()
            .ok_or_else(|| anyhow!("provider exact identity has no stable module ID"))
    }

    /// The fallible surface of `merge_current` as pure checks: every `?`
    /// below runs first, in the same order, in `merge_current` itself, so
    /// this proves exactly what the merge would fail on — without cloning
    /// or walking the history. `preflight_candidate_publication` uses it
    /// instead of a throwaway merge (E25); `merge_current` re-runs it as
    /// its first step and keeps its own interleaved checks, so proof and
    /// merge cannot disagree on current inputs. If a new fallible lookup
    /// is ever added to the merge, it must be added here first, in merge
    /// order — the equivalence tests pin every current failure mode.
    fn resolve_merge_inputs(
        &self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
    ) -> Result<()> {
        if manifests.len() != manifest_ordinals.len() {
            bail!("accepted manifest history lost its source ordinals");
        }
        for module in modules {
            self.module_id_for_object(pinned, module.object)?;
            pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                for object in objects {
                    if !pinned.has_owned_timing_key(*object) {
                        bail!("decoded target object has no exact opened identity");
                    }
                }
            }
        }
        for manifest in manifests {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            self.module_id_for_object(pinned, object)?;
            pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
        }
        for (object, _) in plan.refused_modules() {
            self.module_id_for_object(pinned, object)?;
        }
        // Pin loss degrades at render, never refuses here: a planned
        // module, slot or manifest-fallback replacement without a pin
        // drops only its own rows into a named gap while the other
        // modules publish, so refusing would freeze renderable
        // publications. (`pinned` still feeds the identity checks
        // above.)
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_current(
        &mut self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
        counters: &DiscoveryCounters,
        prearm: &crate::prearm_module::PrearmState,
        learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
    ) -> Result<()> {
        // Proves the fallible surface before cloning: same checks, same
        // order, same first failure as the interleaved checks below.
        self.resolve_merge_inputs(plan, pinned, modules, manifests, manifest_ordinals)?;
        let mut history = self.visible_history().clone();
        let live_views: BTreeSet<_> = modules.iter().map(|module| module.scanned.view).collect();
        prune_selection_inventory(&mut history, &live_views);
        let (current, pin_gaps) = discovery_evidence(plan, pinned, counters, prearm, learned);
        for gap in pin_gaps {
            if let Some(provenance) = gap.provenance {
                self.record_pin_omission(
                    plan,
                    provenance,
                    &gap.skip,
                    gap.slot_baseline,
                    gap.dropped_slot,
                );
            }
            history
                .losses
                .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
                .or_insert(gap.skip);
        }
        self.observe_pin_rejoins(plan, pinned);

        // §4.12 by capture end. Each fresh reading replaces the retained one;
        // a publication with nothing to read keeps what the capture already
        // derived, because a retiring view does not unsay that the scan
        // reached this object. A tombstoned module is skipped outright: a
        // proof a later exact identity collision invalidated is never
        // restored.
        for (object, outcome) in recorroborate_at_capture_end(pinned, modules, manifests, counters)
        {
            let Ok(id) = self.module_id_for_object(pinned, object) else {
                continue;
            };
            if history.corroboration_tombstones.contains(&id) {
                continue;
            }
            // Only a tombstone revokes a standing corroboration. A later
            // publication whose pin set no longer holds the scan's decoded
            // tables — a subprocess exited, its view retired — is less
            // informed, not newer evidence that nothing corroborated this.
            let standing = history.recorroborated.get(&id).copied();
            if standing.is_some_and(corroboration_corroborates)
                && !corroboration_corroborates(outcome)
            {
                continue;
            }
            if outcome == Corroboration::Conflict {
                history.conflicted.insert(id);
            }
            history.recorroborated.insert(id, outcome);
        }

        for mut module in current.modules {
            // A tombstone and a re-derived capture-end outcome are both the
            // final word on this module, not another opinion to union in — so
            // both are applied *after* the merge, and the tombstone wins.
            let settled = if history.corroboration_tombstones.contains(&module.id) {
                Some((false, vec!["uncorroborated"]))
            } else {
                history.recorroborated.get(&module.id).map(|outcome| {
                    (
                        corroboration_corroborates(*outcome),
                        vec![corroboration_label(*outcome)],
                    )
                })
            };
            if let Some((corroborated, corroboration)) = settled.clone() {
                module.corroborated = corroborated;
                module.corroboration = corroboration;
            }
            let id = module.id;
            if let Some(known) = history.modules.get_mut(&id) {
                merge_discovered_module(known, module);
                if let Some((corroborated, corroboration)) = settled {
                    known.corroborated = corroborated;
                    known.corroboration = corroboration;
                }
            } else {
                history.modules.insert(id, module);
            }
        }

        for module in modules {
            let owner = self.module_id_for_object(pinned, module.object)?;
            let provider = pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            // A trusted manifest that locates this object's C_GetInterface
            // states the same fact as a `.dynsym` export of it (a record a
            // getter hook published names only its own hook).
            let located = manifests
                .iter()
                .any(|manifest| locates_interface_getter_in(manifest, pinned, module.object));
            history.standard_exports.entry(owner).or_default().insert(
                if located
                    || module
                        .scanned
                        .exports
                        .iter()
                        .any(|name| name == "C_GetInterface")
                {
                    StandardExportFact::Present
                } else {
                    StandardExportFact::Absent
                },
            );
            // Decoded-target keys for the occurrence pass below: one
            // vector instead of a per-entry B-tree (no node allocation
            // per entry). Occurrence indices count sorted-key runs,
            // which assigns the same per-key multiset the map did.
            let mut target_entries: Vec<(&'static str, Arc<PinnedTimingKey>, u64)> =
                Vec::with_capacity(
                    module
                        .scanned
                        .tables
                        .iter()
                        .map(|table| table.entries.len())
                        .sum(),
                );
            // One exact opened identity per target object, built once per
            // module instead of once per decoded entry.
            let mut timing_keys: BTreeMap<PinnedObjectId, Arc<PinnedTimingKey>> = BTreeMap::new();
            let mut skips = BTreeMap::new();
            let mut surfaces = BTreeMap::new();
            let mut tables = BTreeMap::new();
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                let functions =
                    table.entries.len() + table.null_entries.len() + table.unpinned.len();
                // The same witness `plan::lower_scanned` scores by, so the
                // published linkage and the plan's naming never disagree.
                let exports = ObjectExports {
                    object: module.scanned.key,
                    symbols: &module.exports,
                    getter_present: module.getter_present,
                    witness_fault: module.witness_fault,
                };
                // A proven 68-slot prefix reports a full walk, like the plan.
                // A table an interface record links keeps the raw decoder
                // walk, like the plan: one table never publishes both.
                let walk = published_walk(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &exports,
                );
                let surface = (table.version, walk.to_string(), functions);
                let surface_occurrence = surfaces.entry(surface.clone()).or_insert(0usize);
                let scan_surface = SurfaceOccurrence::Scan {
                    module: owner,
                    version: surface.0,
                    walk: surface.1.clone(),
                    functions,
                    occurrence: *surface_occurrence,
                };
                history
                    .surfaces
                    .entry(scan_surface.clone())
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: format!(
                            "{} table {}.{}",
                            module.scanned.path, table.version.0, table.version.1
                        ),
                        walk: walk.to_string(),
                        acquisition: "ok".into(),
                        functions,
                    });
                let mut inventory_bases = table
                    .file_offset
                    .map(|table_file_offset| {
                        vec![InventorySurfaceBase {
                            provider: provider.clone(),
                            table_file_offset,
                            kind: InventorySurfaceKind::Legacy,
                            name: PrivateSelectionName::Legacy,
                            version: inventory_version_class(table.version),
                            flags: 0,
                            manifest_identity: None,
                        }]
                    })
                    .unwrap_or_default();
                for interface in module
                    .scanned
                    .interfaces
                    .iter()
                    .filter(|interface| interface.table == Some(table_index))
                {
                    let interface_surface = SurfaceOccurrence::Interface {
                        module: owner,
                        index: interface.index,
                        name_class: interface.name_class,
                        version: table.version,
                        walk: table.walk.to_string(),
                        functions,
                    };
                    history
                        .surfaces
                        .entry(interface_surface.clone())
                        .or_insert_with(|| plan::SurfaceSummary {
                            source: format!(
                                "interface[{}] {}",
                                interface.index, interface.name_class
                            ),
                            walk: table.walk.to_string(),
                            acquisition: "ok".into(),
                            functions,
                        });
                    if let Some(table_file_offset) = table.file_offset {
                        inventory_bases.push(InventorySurfaceBase {
                            provider: provider.clone(),
                            table_file_offset,
                            kind: InventorySurfaceKind::Interface,
                            name: private_selection_name(interface, module.scanned.view),
                            version: inventory_version_class(table.version),
                            flags: interface.flags,
                            manifest_identity: None,
                        });
                    }
                }
                let admitted =
                    admit_inventory_keys(&mut history, canonical_inventory_keys(inventory_bases));
                if !admitted.is_empty() {
                    history.selection_inventory.insert(
                        ExactSelectionTable {
                            view: module.scanned.view,
                            provider: provider.clone(),
                            address: table.address,
                            file_offset: table.file_offset.expect("admitted table offset"),
                        },
                        admitted,
                    );
                }
                let table_fact = (table.version, table.entries.len());
                let table_occurrence = tables.entry(table_fact).or_insert(0usize);
                let table_score = table_evidence_score(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &[],
                    &[],
                    &exports,
                );
                let linkage = table_linkage(&table_score);
                let exports_agreeing = export_agreement(table, &exports).agreeing;
                history
                    .tables
                    .entry(TableOccurrence::Scan {
                        module: owner,
                        version: table_fact.0,
                        entries: table_fact.1,
                        occurrence: *table_occurrence,
                    })
                    .and_modify(|known| {
                        // Publication proof is monotonic: a live return
                        // upgrades the initial heuristic linkage, but a later
                        // less-informed reading — a view retired with its
                        // proof — never downgrades a corroborated one.
                        if known.linkage == "heuristic" && linkage != "heuristic" {
                            known.linkage = linkage;
                        }
                        known.exports_agreeing = known.exports_agreeing.max(Some(exports_agreeing));
                    })
                    .or_insert(plan::TableSummary {
                        version: table_fact.0,
                        entries: table_fact.1,
                        source: "scan",
                        file_offset: table.file_offset,
                        linkage,
                        exports_agreeing: Some(exports_agreeing),
                    });
                *table_occurrence += 1;
                *surface_occurrence += 1;

                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                for (entry, object) in table.entries.iter().zip(objects) {
                    let object = match timing_keys.get(object) {
                        Some(key) => key.clone(),
                        None => {
                            let key =
                                Arc::new(pinned.owned_timing_key(*object).ok_or_else(|| {
                                    anyhow!("decoded target object has no exact opened identity")
                                })?);
                            timing_keys.insert(*object, key.clone());
                            key
                        }
                    };
                    target_entries.push((entry.name, object.clone(), entry.file_offset));
                }
                for skipped in table
                    .null_entries
                    .iter()
                    .map(|name| Skipped {
                        subject: (*name).to_string(),
                        reason: "null pointer".into(),
                    })
                    .chain(table.unpinned.iter().cloned())
                {
                    let fact = (skipped.subject.clone(), skipped.reason.clone());
                    let occurrence = skips.entry(fact.clone()).or_insert(0usize);
                    let key = DecodedOccurrence::ScanSkip {
                        module: owner,
                        subject: fact.0,
                        reason: fact.1,
                        occurrence: *occurrence,
                    };
                    history.decoded.insert(key.clone());
                    history.skips.entry(key).or_insert(skipped);
                    *occurrence += 1;
                }
            }
            target_entries.sort_unstable_by(decoded_target_key_cmp);
            let mut occurrence = 0usize;
            for (index, (name, object, file_offset)) in target_entries.iter().enumerate() {
                if index > 0
                    && decoded_target_key_cmp(&target_entries[index - 1], &target_entries[index])
                        == std::cmp::Ordering::Equal
                {
                    occurrence += 1;
                } else {
                    occurrence = 0;
                }
                history.decoded.insert(DecodedOccurrence::Target {
                    module: owner,
                    name: std::borrow::Cow::Borrowed(name),
                    object: object.clone(),
                    file_offset: *file_offset,
                    occurrence,
                });
            }
        }

        // Occurrences of one exact target across every accepted manifest: a
        // repeated claim stays its own occurrence (ordinals remain distinct),
        // while the first one meets the scan's occurrence 0 and merges with it.
        let mut manifest_targets = BTreeMap::new();
        for (manifest, manifest_ordinal) in manifests.iter().zip(manifest_ordinals) {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            let owner = self.module_id_for_object(pinned, object)?;
            let provider = pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
            // A located C_GetInterface getter is the export fact itself: the
            // manifest names where the getter is, so it is present.
            let located = locates_interface_getter_in(manifest, pinned, object);
            let export = match manifest.selection_evidence.acquisition {
                _ if located => StandardExportFact::Present,
                SelectionAcquisition::Queried => StandardExportFact::Present,
                SelectionAcquisition::ExportAbsent => StandardExportFact::Absent,
                SelectionAcquisition::ExportOutsideModule => StandardExportFact::Outside,
            };
            history
                .standard_exports
                .entry(owner)
                .or_default()
                .insert(export);
            let mut manifest_surface_keys = BTreeMap::new();
            let manifest_surface_candidates: Vec<_> = manifest
                .surfaces
                .iter()
                .enumerate()
                .filter(|(_, surface)| selection_surface_usable(surface))
                .filter_map(|(surface_index, surface)| {
                    manifest_inventory_surface_key(
                        provider.clone(),
                        *manifest_ordinal,
                        surface_index,
                        surface,
                    )
                })
                .collect();
            for surface_key in admit_inventory_keys(&mut history, manifest_surface_candidates) {
                if let Some((ordinal, surface_index)) = surface_key.base.manifest_identity
                    && ordinal == *manifest_ordinal
                {
                    manifest_surface_keys.insert(surface_index as usize, surface_key);
                }
            }
            for (surface_index, surface) in manifest.surfaces.iter().enumerate() {
                let surface_key = SurfaceOccurrence::Manifest {
                    module: owner,
                    manifest: *manifest_ordinal,
                    surface: surface_index,
                };
                history
                    .surfaces
                    .entry(surface_key)
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: plan::source_label(&surface.source),
                        walk: crate::manifest_input::effective_surface_walk(surface),
                        acquisition: manifest_acquisition_label(&surface.acquisition),
                        functions: surface.functions.len(),
                    });
                history
                    .tables
                    .entry(TableOccurrence::Manifest {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                    })
                    .or_insert(plan::TableSummary {
                        version: surface
                            .version
                            .map_or((0, 0), |version| (version.major, version.minor)),
                        entries: surface.functions.len(),
                        source: "manifest",
                        file_offset: None,
                        linkage: "manifest",
                        exports_agreeing: None,
                    });
                for (function_index, function) in surface.functions.iter().enumerate() {
                    let key = DecodedOccurrence::ManifestFunction {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                        function: function_index,
                    };
                    match manifest_function_target(manifest, pinned, &function.resolution) {
                        Some((object, file_offset)) => {
                            let fact = (function.name.clone(), object, file_offset);
                            let occurrence = manifest_targets.entry(fact.clone()).or_insert(0usize);
                            history.decoded.insert(DecodedOccurrence::Target {
                                module: owner,
                                name: std::borrow::Cow::Owned(fact.0),
                                object: Arc::new(fact.1),
                                file_offset: fact.2,
                                occurrence: *occurrence,
                            });
                            *occurrence += 1;
                        }
                        // Nothing the scan can have decoded too: it is counted
                        // under its own manifest-record identity, and skipped.
                        None => {
                            history.decoded.insert(key.clone());
                        }
                    }
                    if let Some(skipped) = manifest_function_skip(
                        manifest,
                        pinned,
                        &function.name,
                        &function.resolution,
                    ) {
                        history.skips.entry(key).or_insert(skipped);
                    }
                }
            }
            if history
                .manifest_selection_ordinals
                .insert(*manifest_ordinal)
            {
                if manifest.selection_evidence.selection_truncated {
                    history.selection_truncated = true;
                    insert_selection_loss_for(
                        &mut history,
                        "offline interface selection",
                        OFFLINE_SELECTION_LOSS_REASON,
                    );
                }
                for query in &manifest.selection_evidence.queries {
                    let mut matches = Vec::new();
                    let mut match_loss = false;
                    for found in &query.inventory_matches {
                        let Some(surface) = manifest_surface_keys.get(&found.surface) else {
                            match_loss = true;
                            continue;
                        };
                        matches.push(LiveInventoryMatch {
                            surface: surface.clone(),
                            name_agrees: found.name_agrees,
                            version_agrees: found.version_agrees,
                        });
                    }
                    if query.helper_failure.is_some() || match_loss {
                        history.selection_truncated = true;
                        insert_selection_loss_for(
                            &mut history,
                            "offline interface selection",
                            OFFLINE_SELECTION_LOSS_REASON,
                        );
                    }
                    record_selection_in(
                        &mut history,
                        LiveSelectionTuple {
                            module: owner,
                            request: query.request,
                            rv: query.rv,
                            result: query.result,
                            inventory_matches: matches,
                            authority: query.authority,
                            count: 1,
                        },
                        false,
                    );
                }
            }
        }

        let retired_scan_gaps: Vec<_> = history
            .losses
            .iter()
            .filter(|(_, skipped)| scan_gap_this_capture_attached(&plan.modules, skipped))
            .map(|(key, _)| key.clone())
            .collect();
        for key in retired_scan_gaps {
            history.losses.remove(&key);
            history.scan_gap_tombstones.insert(key);
        }
        for skipped in &counters.object_skips {
            let key = scan_gap_key(skipped);
            if scan_gap_this_capture_attached(&plan.modules, skipped) {
                history.scan_gap_tombstones.insert(key);
            } else if !history.scan_gap_tombstones.contains(&key) {
                history.losses.entry(key).or_insert_with(|| skipped.clone());
            }
        }
        for (object, refused, refused_kind) in plan.refused_modules_typed() {
            let id = self.module_id_for_object(pinned, object)?;
            // A capacity lowering keeps its own high-water entry, never the
            // refusal entry: the module attached, so the lowering neither
            // replaces nor blocks an omission or refusal for it, in either
            // arrival order. Among lowerings the largest lowered count the
            // capture saw is kept, like every omission above.
            if refused_kind == plan::RefusalKind::CapacityLowering {
                let known = history
                    .lowerings
                    .entry(id)
                    .or_insert_with(|| refused.clone());
                let larger = matches!(
                    (
                        plan::capacity_lowered_count(&known.reason),
                        plan::capacity_lowered_count(&refused.reason),
                    ),
                    (Some(known), Some(current)) if current > known
                );
                if larger {
                    known.clone_from(refused);
                }
                continue;
            }
            // One record per module, a high-water mark like every omission
            // above: a whole refusal stays the capture's record of it and
            // outranks any growth omission (G-03); among growth omissions the
            // largest omitted count the capture saw is kept, so a growth that
            // later shrinks never under-reports what was missed. That count
            // is a lower bound on the endpoints omitted over the capture.
            // Whole capacity refusals rank by what they needed the same way
            // (PD-T6-1); any other whole refusal stays first-wins, except an
            // awaiting-publication gap, which any counted capacity refusal
            // replaces: "nothing published yet" no longer describes a module
            // whose published set names a demand.
            let rank = |reason: &str| {
                (
                    !plan::is_growth_omission(reason),
                    plan::growth_omitted_count(reason).unwrap_or(0),
                )
            };
            let known = history
                .refusals
                .entry(id)
                .or_insert_with(|| (refused.clone(), refused_kind));
            let larger_whole = matches!(
                (
                    plan::whole_refusal_needed_count(&known.0.reason),
                    plan::whole_refusal_needed_count(&refused.reason),
                ),
                (Some(known), Some(refused)) if refused > known
            );
            // PA-5 I1: a later prefix record replaces an earlier whole-refusal
            // record for the same closure module. Without this the report says
            // "not attached" while the prefix is counting calls. JK-22a: the
            // same holds for a later provider-prefix record replacing an
            // earlier whole refusal for the same provider module.
            let prefix_replaces_whole = (plan::is_closure_array_refusal(&known.0.reason)
                && plan::is_closure_array_prefix(&refused.reason))
                || (plan::whole_refusal_needed_count(&known.0.reason).is_some()
                    && plan::is_provider_prefix(&refused.reason));
            // An awaiting-publication record ranks below any counted capacity
            // refusal for the same module: once its published set names a
            // demand, the earlier "nothing published yet" is stale. Never the
            // reverse: the counted refusal is the high-water mark. Keyed on
            // the merge-time kinds, never on the wording.
            let unpublished_replaced_by_counted = known.1 == plan::RefusalKind::AwaitingPublication
                && refused_kind == plan::RefusalKind::CapacityWhole;
            if larger_whole
                || prefix_replaces_whole
                || unpublished_replaced_by_counted
                || (plan::is_growth_omission(&known.0.reason)
                    && rank(&refused.reason) >= rank(&known.0.reason))
            {
                known.0.clone_from(refused);
                known.1 = refused_kind;
            }
        }
        for fallback in current.manifest_object_fallbacks {
            let key = (fallback.manifest, fallback.object);
            if !history.fallback_tombstones.contains(&key) {
                history.fallbacks.entry(key).or_insert(fallback);
            }
        }
        // All three stay pure high-water marks of what the plan reports.
        // What the capture-end re-derivation adds or removes is held in
        // `recorroborated`, and `discovery` combines the two once — a latch
        // that could drop below `current` would let one module's re-derivation
        // absorb another module's tombstone gap. The spill latch below is the
        // separately-kept history `plan.rs` promises: the plan's counter
        // resolves on a live merge, this one never does.
        history.conflicts = history.conflicts.max(current.conflicts);
        history.uncorroborated = history.uncorroborated.max(current.uncorroborated);
        history.uncorroborated_candidates = history
            .uncorroborated_candidates
            .max(plan.uncorroborated_candidates);
        history.scan_unavailable = history.scan_unavailable.take().or(current.scan_unavailable);
        history.scan_ms = history.scan_ms.max(current.scan_ms);
        history.vendor_interfaces = history.vendor_interfaces.max(plan.vendor_interfaces);
        if history.interface_list.is_empty() || history.interface_list == "absent" {
            history.interface_list.clone_from(&plan.interface_list);
        }
        self.replace_visible_history(history);
        Ok(())
    }

    fn apply_to_plan(&self, plan: &mut plan::AttachPlan) {
        let history = self.visible_history();
        plan.entries_seen = history.decoded.len();
        plan.surfaces = history.surfaces.values().cloned().collect();
        plan.skipped = self
            .visible_history()
            .skips
            .values()
            .chain(history.losses.values())
            .cloned()
            .collect();
        plan.modules_skipped = history
            .refusals
            .values()
            .map(|(skipped, _)| skipped.clone())
            .chain(history.lowerings.values().cloned())
            .collect();
        plan.vendor_interfaces = history.vendor_interfaces;
        if !history.interface_list.is_empty() {
            plan.interface_list.clone_from(&history.interface_list);
        }
    }

    fn discovery(
        &self,
        plan: &plan::AttachPlan,
        excluded: &[crate::discovery::scan::ExcludedRecord],
        excludes: &[std::path::PathBuf],
        forwarding: &[std::path::PathBuf],
    ) -> render::DiscoveryEvidence {
        let history = self.visible_history();
        let modules: Vec<render::DiscoveredModule> = history
            .modules
            .values()
            .cloned()
            .map(|mut module| {
                module.tables = history
                    .tables
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, table)| table.clone())
                    .collect();
                module.skipped = history
                    .skips
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, skipped)| render::capture_skipped_out(skipped))
                    .collect();
                module
            })
            .collect();
        // The three facts, combined once: the attach-time high-water mark, the
        // corroborations the capture-end §4.12 pass derived out of it, and the
        // revoked proofs it never counted. Kept apart until here so no order of
        // publications can let one cancel another.
        let derived_conflicts = history.conflicted.len() as u64;
        let derived_corroborated = history
            .recorroborated
            .values()
            .filter(|outcome| corroboration_corroborates(**outcome))
            .count() as u64;
        let (excluded_modules, unmatched_excludes) = render::aggregate_excluded(excluded, excludes);
        let module_keys: Vec<(plan::ModuleId, String, (u64, u64), u64)> = modules
            .iter()
            .map(|module| (module.id, module.path.clone(), module.dev, module.ino))
            .collect();
        let (forwarding_declared, unmatched_forwarding) =
            render::match_forwarding_inputs(forwarding, &module_keys);
        render::DiscoveryEvidence {
            modules,
            forwarding_declared,
            unmatched_forwarding,
            conflicts: history.conflicts.saturating_add(derived_conflicts),
            uncorroborated: history
                .uncorroborated
                .saturating_sub(derived_corroborated)
                .saturating_add(history.uncorroborated_tombstones),
            module_ambiguous: plan.module_ambiguous as u64,
            // Lifetime spill exposure: the latched maximum, never below the
            // current plan — projection paths that skip a merge (restore,
            // invalidation) must not hide what the engine holds right now.
            uncorroborated_candidates: history
                .uncorroborated_candidates
                .max(plan.uncorroborated_candidates),
            modules_skipped: history
                .refusals
                .values()
                .map(|(skipped, _)| skipped_out(skipped))
                .chain(history.lowerings.values().map(skipped_out))
                .collect(),
            manifest_object_fallbacks: history.fallbacks.values().cloned().collect(),
            scan_unavailable: history.scan_unavailable.clone(),
            scan_ms: history.scan_ms,
            excluded_modules,
            unmatched_excludes,
            ..render::DiscoveryEvidence::default()
        }
    }

    #[cfg(test)]
    fn module_key(&self, id: plan::ModuleId) -> Option<&PinnedTimingKey> {
        self.module_keys.get(&id)
    }
}

fn extend_occurrences<T: Clone + PartialEq>(retained: &mut Vec<T>, incoming: Vec<T>) {
    let mut seen = Vec::new();
    for item in incoming {
        let occurrence = seen.iter().filter(|known| *known == &item).count();
        if retained.iter().filter(|known| *known == &item).count() <= occurrence {
            retained.push(item.clone());
        }
        seen.push(item);
    }
}

/// The union of two source sets in the one order the schema allows:
/// `scan`, `manifest`, `prearm` subsets in that canonical order
/// (docs/schema/observed-profile-v2.md, "in that canonical order",
/// extended by packet 6.13). This is the order `PinnedObjects::sources`
/// already emits; a union that appends in arrival order does not, and a
/// manifest-first module the scan only reaches later renders the illegal
/// `["manifest", "scan"]`.
fn canonical_sources(retained: &[&'static str], incoming: &[&'static str]) -> Vec<&'static str> {
    ["scan", "manifest", "prearm"]
        .into_iter()
        .filter(|source| retained.contains(source) || incoming.contains(source))
        .collect()
}

/// Merges one snapshot's `objects[]` into the retained set. `objects[]` is
/// "every object this module's planned slots attach into" — one entry per
/// object — and each snapshot already holds one entry per object. A later
/// snapshot of the *same* object with a grown source set is that object
/// described better, not a second object, so it coalesces rather than
/// accumulating. Entries that differ in anything but `sources` are left
/// distinct: this merge unions ownership, it never discards an identity fact.
fn merge_object_summaries(
    retained: &mut Vec<render::ObjectSummary>,
    incoming: Vec<render::ObjectSummary>,
) {
    let identity = |object: &render::ObjectSummary| render::ObjectSummary {
        sources: Vec::new(),
        ..object.clone()
    };
    for object in incoming {
        match retained
            .iter_mut()
            .find(|known| identity(known) == identity(&object))
        {
            Some(known) => known.sources = canonical_sources(&known.sources, &object.sources),
            None => retained.push(object),
        }
    }
}

fn merge_discovered_module(
    retained: &mut render::DiscoveredModule,
    incoming: render::DiscoveredModule,
) {
    merge_object_summaries(&mut retained.objects, incoming.objects);
    extend_occurrences(&mut retained.tables, incoming.tables);
    extend_occurrences(&mut retained.skipped, incoming.skipped);
    retained.interfaces = retained.interfaces.max(incoming.interfaces);
    retained.corroborated |= incoming.corroborated;
    retained.sources = canonical_sources(&retained.sources, &incoming.sources);
    for outcome in incoming.corroboration {
        if !retained.corroboration.contains(&outcome) {
            retained.corroboration.push(outcome);
        }
    }
    // The incoming snapshot's interval state supersedes: a module that lost
    // its pre-arm source is genuinely unwatched, and a live watch's current
    // state is always fresher than the retained one. The deciding admission
    // class likewise supersedes when present: early evidence may show a
    // closure array as heuristic/corroborated before all its lookalike
    // tables decode, and the retained record must end at the deciding
    // class, never the first impression. Attach keys only move
    // forward into set, never back to unset: assembly runs once at capture
    // end, and a later snapshot must not clobber assembled keys with `None`.
    if incoming.admission_class.is_some() {
        retained.admission_class = incoming.admission_class;
    }
    retained.watch = incoming.watch;
    if incoming.attached_at_ns.is_some() {
        retained.attached_at_ns = incoming.attached_at_ns;
    }
    if incoming.unobserved_windows.is_some() {
        retained.unobserved_windows = incoming.unobserved_windows;
    }
    if incoming.first_attached_at_ns.is_some() {
        retained.first_attached_at_ns = incoming.first_attached_at_ns;
    }
    if incoming.first_attach_points.is_some() {
        retained.first_attach_points = incoming.first_attach_points;
    }
    // The loader note only moves forward into set, like the attach keys:
    // a learned module stays learned however many snapshots merge.
    if incoming.first_loaded_by.is_some() {
        retained.first_loaded_by = incoming.first_loaded_by;
    }
}

struct ScanInput {
    modules: Vec<ScannedModule>,
    pins: PinnedObjects,
    counters: DiscoveryCounters,
}

type InventoryScan = (ProcessViewId, Vec<ScannedModule>, PinnedObjects);
type InventoryNewView = (ProcessView, Vec<ScannedModule>, PinnedObjects);
/// Successful scans, pids whose rescan failed (the failure path published),
/// pids whose rescan the tick quantum deferred before it ran (nothing
/// published for the view itself; only the tick-level deferral skip), and
/// the tick's skips. Failed and deferred alike stay queued for retry; only
/// failed ones are settled losses.
type InventoryScanOutcome = (
    Vec<InventoryScan>,
    BTreeSet<u32>,
    BTreeSet<u32>,
    Vec<Skipped>,
);
type PendingViewRetirements = BTreeMap<ProcessViewId, RetirementCause>;
struct PendingEndedPidRetirement {
    owner: ProcessView,
    proof: crate::attach::EndedPidRetirement,
}
/// One ended loader origin (R-1): the pid, admission time and pin of a
/// view removed as ExpectedRemoval. The pin holds the original task.
struct EndedLoaderOrigin {
    pid: u32,
    admitted_ns: u64,
    pin: Arc<PidPin>,
}
/// Bound for the ended-loader-origin ledger: one suffices for Pid
/// scope; cgroup/system churn evicts oldest first (fail-closed: a
/// late record without its origin stays a real loss).
const MAX_ENDED_LOADER_ORIGINS: usize = 32;
type TerminalSelectionHandoffs = BTreeMap<u16, Vec<DiscoveryRecord>>;
type DiscoveryCollector<'a> =
    dyn FnMut(&mut dyn EngineSession) -> Result<(Vec<DiscoveryRecord>, u64)> + 'a;
/// The tick quantum's clock: one `Option<u64>` mono-ns poll per call, in
/// the scheduler-hook style (`None` is a failed clock read). Production
/// passes `crate::attach::monotonic_ns`; tests pass a scripted closure.
/// Threaded through the refreshed-scan and newcomer-admission loops so an
/// injected clock can expire mid-path; the poll count and order match the
/// direct reads it replaces exactly.
type TickClock<'a> = dyn FnMut() -> Option<u64> + 'a;

type SlotCompletion = (u32, Option<u64>);
type TargetAttachResult = (Vec<u32>, Vec<SlotCompletion>);

/// Exactly the `Session` surface the discovery/pause path already uses. It
/// exists so the Engine/coordinator lifecycle can be driven without loading a
/// BPF object; `Session` is the only production implementation and every method
/// is a plain delegation to the existing inherent one.
pub(crate) trait EngineSession {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        None
    }
    fn has_slot_link(&self, _: u32) -> bool {
        false
    }
    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, and no native retirement is pending or
    /// uncertain. Fail-closed default: unknown sessions detach nothing.
    fn revival_detached(&self, _: &BTreeSet<usize>) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Fail-closed default.
    fn revival_finalized(&self, _: u32) -> bool {
        false
    }
    /// The session's retained attach-complete instant for one slot, if it
    /// ever attached (packet 6.13, R2-D1-5). Scripted sessions override.
    fn slot_attached_at(&self, _: u32) -> Option<u64> {
        None
    }
    /// The session's first attach (begin instant, completion stamp) for
    /// one attach point over every slot that ever held it.
    fn key_first_attach(&self, _: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        None
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        crate::attach::PhysicalGapSummary::default()
    }
    fn prepare_ended_pid_retirement(
        &self,
        _: &ProcessView,
        _: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        None
    }
    fn mutation_stopped(&self) -> bool {
        false
    }
    /// 6.14 Option A: whether the session's instance-continuity hooks
    /// are refused (or were never wanted), so an empty exit summary is
    /// `unknown`, never a watched-provider negative. Fail-closed
    /// default: sessions that cannot prove live hooks classify every
    /// kind-7 summary as hooks-refused unknown.
    fn instance_hooks_refused(&self) -> bool {
        true
    }
    /// Whether the session's static probes fire for every process in
    /// scope, rather than being bound to one pid's task. Fail-closed
    /// default: unknown sessions are treated as pid-bound.
    fn static_probes_process_wide(&self) -> bool {
        false
    }
    fn bind_exec(
        &self,
        _: &ProcessView,
        _: u64,
        _: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        None
    }
    fn prepare_preservation(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        None
    }
    fn validate_preservation(
        &mut self,
        _: &crate::attach::PreservationReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn prepare_completed_rearm(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        None
    }
    fn validate_completed_rearm(
        &mut self,
        _: &crate::attach::CompletedRearmReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn capture_policy(&self) -> CapturePolicy;
    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>>;
    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance.
    /// `discovery_dequeue` serves that FIFO first, so ring order is kept.
    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome>;
    /// DISCOVERY items currently held in the session FIFO: staged items
    /// hold shared-allowance credits until a dequeue transfers them.
    fn staged_discovery_len(&self) -> usize;
    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)>;

    /// Only the actual Session implementation can expose its original
    /// Q-bounded drain here. Other native leaves refuse by default.
    fn collect_collected_finish_discovery(
        &mut self,
        _q: &crate::attach::CollectedFinishQ,
        _quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        bail!("this native leaf has no original Q-bounded discovery drain")
    }
    fn prepare_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn begin_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn poll_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn cancel_collected_static_retirement(
        &mut self,
        _input: Option<&RetainedRetirementInput>,
        _ticket: Option<&CollectedRetirementTicket>,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn defer_collected_partial_groups(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<DeferralProgress> {
        bail!("this native leaf has no collected carrier")
    }
    // T3's carrier predicate; consumed by T4b (G24).
    #[allow(dead_code)]
    fn collected_retirement_is_physical(&self) -> bool {
        true
    }
    fn counter_snapshot(&self) -> Result<CounterSnapshot>;
    /// The session's EVENTS domain, for first-use loss sampling across the
    /// startup split (startup T3): the sampler takes the trait now that the
    /// arming stages run against `&mut dyn EngineSession` past the ready
    /// line. The scripted session answers a test stand-in.
    #[cfg(test)]
    fn events_domain(&self) -> crate::events::EventsDomain;
    fn process_creation_tracking_unavailable(&self) -> Option<&str>;
    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()>;
    fn detach_failures(&self) -> &[String];
    fn lifecycle_tracking_unavailable(&self) -> Option<&str>;
    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()>;
    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult>;
    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion (fix6 A3), overwritten per call: the engine withholds
    /// exactly these for a next-tick retry instead of deactivating them.
    /// Fail-closed default: sessions that cannot report exhaustion keep
    /// today's deactivate-every-failure behavior.
    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Counter growth staging for this candidate plan. Sessions without
    /// banks refuse; scripted sessions record and replay.
    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        let _ = (plan, objects, reserve);
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::StagedWithoutBanks))
    }
    /// Check name for the last counter staging call when it refused a bare
    /// `Topology`, `None` otherwise. Real sessions report the recorded
    /// check; scripted sessions report their scripted name.
    fn last_counter_stage_check(&self) -> Option<&'static str> {
        None
    }
    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome>;
    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome>;
    fn begin_global_static_retirement(
        &mut self,
        _: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Ok(None)
    }
    /// Whether a global native retirement is already pending or
    /// uncertain. Fail-closed default: sessions without a retirement
    /// worker keep the ordinary async global path.
    fn global_retirement_blocking(&self) -> bool {
        true
    }
    fn poll_global_retirement(&mut self, _: &RetirementTicket) -> RetirementPoll {
        RetirementPoll::Refused
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        _: &ProcessView,
        _: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool;
    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool;
    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)>;
    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure>;
    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool);
    fn arm_pause(&mut self) -> Result<()>;
    fn pause_state(&self) -> Result<Option<u64>>;
    fn remove_pause(&mut self) -> Result<Option<u64>>;
}

fn require_original_q(q: Option<&CollectedFinishQ>) -> Result<&CollectedFinishQ> {
    q.context("collected retirement needs the original Q")
}

impl EngineSession for Session {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        Session::reexec_diagnostic(self)
    }
    fn has_slot_link(&self, slot: u32) -> bool {
        Session::has_slot_link(self, slot)
    }
    fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        Session::revival_detached(self, retired)
    }
    fn revival_finalized(&self, slot: u32) -> bool {
        Session::revival_finalized(self, slot)
    }
    fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        Session::slot_attached_at(self, slot)
    }
    fn key_first_attach(&self, key: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        Session::key_first_attach(self, key)
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        Session::physical_gap_summary(self)
    }
    fn prepare_ended_pid_retirement(
        &self,
        view: &ProcessView,
        slots: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        Session::prepare_ended_pid_retirement(self, view, slots)
    }
    fn mutation_stopped(&self) -> bool {
        Session::mutation_stopped(self)
    }
    fn instance_hooks_refused(&self) -> bool {
        Session::instance_tracking(self).refused().is_some()
    }
    fn static_probes_process_wide(&self) -> bool {
        Session::scope_filter(self).is_none()
    }
    fn bind_exec(
        &self,
        view: &ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        Session::bind_exec(self, view, serial, record)
    }
    fn prepare_preservation(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        Session::prepare_preservation(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_preservation(
        &mut self,
        receipt: &crate::attach::PreservationReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_preservation(self, receipt, binding, view, serial, objects)
    }
    fn prepare_completed_rearm(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        Session::prepare_completed_rearm(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_completed_rearm(
        &mut self,
        receipt: &crate::attach::CompletedRearmReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_completed_rearm(self, receipt, binding, view, serial, objects)
    }
    fn capture_policy(&self) -> CapturePolicy {
        Session::capture_policy(self)
    }

    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>> {
        Session::discovery_dequeue(self)
    }

    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome> {
        Session::stage_discovery(self, quantum, engine_held)
    }

    fn staged_discovery_len(&self) -> usize {
        Session::staged_discovery_len(self)
    }

    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        Session::collect_discovery_to_position(self, stop, quantum)
    }

    fn collect_collected_finish_discovery(
        &mut self,
        q: &crate::attach::CollectedFinishQ,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        self.collected_finish_discovery_domain(q)?;
        self.collect_discovery_to_position(q.discovery_stop(), quantum)
    }

    fn prepare_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::prepare_collected_static_retirement(self, q, input, reserve, work)
    }

    fn begin_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::begin_collected_static_retirement(self, q, ticket, work)
    }

    fn poll_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::poll_collected_static_retirement(self, q, ticket, work)
    }

    fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        Session::cancel_collected_static_retirement(self, input, ticket, work)
    }

    fn defer_collected_partial_groups(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        let q = require_original_q(q)?;
        Session::defer_collected_partial_groups(self, q, input, reserve, work)
    }

    fn collected_retirement_is_physical(&self) -> bool {
        Session::collected_retirement_is_physical(self)
    }

    fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        Session::counter_snapshot(self)
    }

    #[cfg(test)]
    fn events_domain(&self) -> crate::events::EventsDomain {
        Session::events_domain(self)
    }

    fn process_creation_tracking_unavailable(&self) -> Option<&str> {
        Session::process_creation_tracking_unavailable(self)
    }

    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        Engine::read_selection_table(view, address, layout, budget)
    }

    fn detach_failures(&self) -> &[String] {
        Session::detach_failures(self)
    }

    fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
        Session::lifecycle_tracking_unavailable(self)
    }

    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()> {
        Session::preflight_targets(self, targets, objects)
    }

    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        Session::attach_targets(self, targets, objects, ended)
    }

    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        Session::attach_exhausted_slots(self)
    }

    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        Session::stage_counter_growth(self, plan, objects, reserve)
    }

    fn last_counter_stage_check(&self) -> Option<&'static str> {
        Session::last_counter_stage_check(self)
    }

    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        Session::replace_targets(self, plan, replace, objects)
    }

    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_slots(self, slots)
    }
    fn begin_global_static_retirement(
        &mut self,
        slots: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Session::begin_global_static_retirement(self, slots)
    }
    fn global_retirement_blocking(&self) -> bool {
        Session::global_retirement_blocking(self)
    }
    fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        Session::poll_global_retirement(self, ticket)
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_failed_slots(self, slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        owner: &ProcessView,
        ended: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        Session::detach_ended_pid_slots(self, slots, owner, ended)
    }

    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        Session::has_dynamic_link(self, context, "dl_debug_state", object, file_offset, cookie)
    }

    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        Session::has_dynamic_export(self, context, target, cookie, abi)
    }

    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        Session::attach_dynamic_export(self, context, pid, target, cookie, abi, objects)
    }

    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        Session::attach_dynamic_loader(self, context, pid, object, file_offset, cookie, objects)
    }

    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        Session::detach_dynamic_context(self, context)
    }

    fn arm_pause(&mut self) -> Result<()> {
        Session::arm_pause(self)
    }

    fn pause_state(&self) -> Result<Option<u64>> {
        Session::pause_state(self)
    }

    fn remove_pause(&mut self) -> Result<Option<u64>> {
        Session::remove_pause(self)
    }
}

/// An incomplete terminal pull owns its exact off-ring prefix: move-only, so
/// the prefix has exactly one owner (this error or the batch it moves
/// into). A work-quantum stop, a shared-storage stop and a transport
/// failure are three distinct meanings; none is ever an empty observation.
pub(crate) struct IncompleteTerminalDrain {
    pub(crate) records: Vec<DiscoveryRecord>,
    pub(crate) malformed: u64,
    pub(crate) unvalidated_records: u64,
    /// The drain stopped at its work quantum, not on a failure: the prefix is
    /// exact and the rest is still queued on the ring for the next drain.
    pub(crate) backlog: bool,
    /// The drain stopped at the shared 4,096-item allowance with the queue
    /// not observed empty: the prefix is exact, the rest stays unread, and
    /// the operation retries only after owned items settle. Never complete.
    pub(crate) capacity_blocked: bool,
    /// Prefix records already moved into the terminal batch when this signal
    /// was rebuilt after the move. `records` is empty then; the count keeps
    /// the retry diagnostic exact without a second owned copy.
    moved_to_batch: usize,
    cause: String,
}

impl IncompleteTerminalDrain {
    pub(crate) fn new(
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        unvalidated_records: u64,
        cause: anyhow::Error,
    ) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records,
            backlog: false,
            capacity_blocked: false,
            moved_to_batch: 0,
            cause: cause.to_string(),
        }
    }

    pub(crate) fn backlog(records: Vec<DiscoveryRecord>, malformed: u64) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records: 0,
            backlog: true,
            capacity_blocked: false,
            moved_to_batch: 0,
            cause: DISCOVERY_DRAIN_BACKLOG_REASON.into(),
        }
    }

    pub(crate) fn capacity_blocked(
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        unvalidated_records: u64,
    ) -> Self {
        Self {
            records,
            malformed,
            unvalidated_records,
            backlog: false,
            capacity_blocked: true,
            moved_to_batch: 0,
            cause: DISCOVERY_CAPACITY_BLOCKED_REASON.into(),
        }
    }
}

impl std::fmt::Debug for IncompleteTerminalDrain {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IncompleteTerminalDrain")
            .field("records", &self.records.len())
            .field("malformed", &self.malformed)
            .field("unvalidated_records", &self.unvalidated_records)
            .field("backlog", &self.backlog)
            .field("capacity_blocked", &self.capacity_blocked)
            .field("moved_to_batch", &self.moved_to_batch)
            .field("cause", &self.cause)
            .finish()
    }
}

impl std::fmt::Display for IncompleteTerminalDrain {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let retained = self.records.len().saturating_add(self.moved_to_batch);
        write!(
            formatter,
            "{}; {} terminal record{} retained for retry",
            self.cause,
            retained,
            if retained == 1 { "" } else { "s" },
        )
    }
}

impl std::error::Error for IncompleteTerminalDrain {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetirementCause {
    ExecRefresh,
    ExpectedRemoval,
    GenerationLost,
}

impl RetirementCause {
    fn merge(self, incoming: Self) -> Self {
        use RetirementCause::{ExecRefresh, ExpectedRemoval, GenerationLost};
        match (self, incoming) {
            (GenerationLost, _) | (_, GenerationLost) => GenerationLost,
            (ExpectedRemoval, _) | (_, ExpectedRemoval) => ExpectedRemoval,
            (ExecRefresh, ExecRefresh) => ExecRefresh,
        }
    }
}

/// One scripted pin-probe answer for `pin_probe_script`, consumed in order
/// by the next probe of the same kind. A probe that meets an answer of the
/// other kind panics: the script no longer matches the code's observation
/// sequence, which is a test bug, never a fallback to the live pin.
#[cfg(test)]
#[derive(Debug)]
pub(crate) enum PinProbeAnswer {
    Exited(Result<bool, String>),
    State(Option<Result<OriginalGenerationState, String>>),
}

pub(crate) struct DeferredDiscoveryItem {
    pub(crate) before_ns: u64,
    pub(crate) after_ns: u64,
    pub(crate) item: crate::events::DiscoveryItem,
    pub(crate) terminal_batch: Option<TerminalBatch>,
}

impl std::fmt::Debug for DeferredDiscoveryItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredDiscoveryItem")
            .field("before_ns", &self.before_ns)
            .field("after_ns", &self.after_ns)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for DeferredDiscoveryItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("pause-owned discovery item requires coordinator classification")
    }
}

impl std::error::Error for DeferredDiscoveryItem {}

/// A nested collector pulled fresh session records while a pressure service
/// pass owned the dispatch order. The pulled prefix is stashed behind the
/// parked records by the service pass itself; this error only tells the
/// nested caller its operation cannot complete in this episode. It is never
/// empty, complete, backlog or failure evidence.
#[derive(Debug)]
struct PressureOrderingBlocked;

impl std::fmt::Display for PressureOrderingBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a nested collection would dispatch fresh records ahead of parked discovery records",
        )
    }
}

impl std::error::Error for PressureOrderingBlocked {}

/// A dequeue refused for shared-storage capacity: the pull stopped at the
/// allowance with the queue not observed empty. Collectors map it to a
/// capacity-blocked drain that retains its exact prefix; it is never
/// empty, complete, backlog or failure evidence.
#[derive(Debug)]
pub(crate) struct DiscoveryCapacityBlocked;

impl std::fmt::Display for DiscoveryCapacityBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the live discovery pull stopped at the shared storage allowance with records still unread",
        )
    }
}

impl std::error::Error for DiscoveryCapacityBlocked {}

/// The single queued request a pressure service pass may complete: its pid
/// and the snapshot serial the pass revalidates before completing. A
/// renewed serial keeps its newer work; the pass never completes a serial
/// it did not select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PressureSelection {
    pid: u32,
    serial: u64,
}

/// Identifies a parked pressure head across service opportunities, so one
/// bounded rotation belongs to exactly one held head. A new head starts a
/// new episode; the episode is discarded when the head settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PressureHeadKey {
    pid_tgid: u64,
    kind: u8,
    case_id: u8,
    hook_ts_ns: u64,
}

/// One held head's service episode: the request snapshot taken when the
/// head parked (at most 256 entries, pid order) and the entries one
/// bounded rotation already ruled out. Entries are ruled out when their
/// selected transaction frees no slot — failed, deferred or absent — so
/// no entry is retried within the episode and rotation ends after at most
/// one pass over the snapshot with an honest head refusal.
#[derive(Debug, Clone)]
struct PressureEpisode {
    head: PressureHeadKey,
    snapshot: BTreeMap<u32, (u64, Option<ProcessViewId>)>,
    ruled_out: BTreeSet<u32>,
}

/// What a pressure service pass must leave untouched. `pids` names every
/// pid an undispatched owned record requires; `block_all` shields every
/// retained context when some owned record's ownership cannot be narrowed
/// to a pid at all.
#[derive(Debug, Clone, Default)]
struct PressureProtection {
    pids: BTreeSet<u32>,
    block_all: bool,
}

/// What one selected-request service transaction did: whether anything
/// changed, and whether it ran a real attempt (a scan, an arm, an
/// admission or a completion with a working clock). A quantum/clock
/// deferral changes nothing and attempts nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PressureServiceOutcome {
    changed: bool,
    attempted: bool,
}

struct ManifestInput {
    path: PathBuf,
    manifest: Manifest,
    pins: PinnedObjects,
    stale: Vec<StaleManifestObject>,
}

/// The capture's `--prearm-module` pin call (packet 6.13, R2-D1-1/2/3):
/// pinned once at startup, all-or-nothing, and retained for the capture's
/// lifetime. One input (one pin call over every path, so the shared
/// accounting holds), resolved fresh against the current pin set before
/// each plan build.
struct PrearmInput {
    pins: PinnedObjects,
    inputs: Vec<PrearmPinnedInput>,
}

/// One file-identity proof for owned run-tree learning (E1): a
/// provider module's owning view, display path and resolved pin
/// object, plus the loader program named under the proving view's
/// pidfd (or the finite unknown when the loader was already gone).
/// Both proof paths (the watch's synchronous scans and the live
/// apply path) lower to this before staging; staging never
/// re-resolves a bare pid, so a recycled pid is never named. The
/// proof also carries the scan's decoded module (tables and
/// interfaces): learning persists them as run-persistent scan
/// inputs, so a getter-only provider (hidden symbols, no exports
/// to pre-arm) still attaches its table functions without waiting
/// for frame admission.
///
/// Naming is charged: producers build proofs unnamed
/// (`loader_exe: None, loader_unknown_reason: None`) and the
/// consumer names each proof under its proving pidfd only once a
/// stride credit is available (INV-2). Retired-prover (CARRIED)
/// proofs arrive pre-named to the finite unknown (no pidfd ever
/// existed to name under); tests may also pass pre-named proofs,
/// which stage without further naming.
#[derive(Clone)]
struct OwnedLearnProof {
    view: ProcessViewId,
    path: String,
    object: PinnedObjectId,
    loader_exe: Option<String>,
    loader_unknown_reason: Option<&'static str>,
    module: ScannedModule,
}

/// The already-staged key for one owned-learn proof: the proving
/// file's digest plus the raw observation (mount namespace, maps
/// key, path). See `owned_learned_staged`.
type OwnedLearnedKey = (String, crate::process::MountNamespaceId, ObjectKey, String);

/// What one [`Engine::stage_learned_file`] call did: terminal
/// (staged, refused past the cap, or settled through another path —
/// the key is noted either way) or failed duplicating/statting the
/// held file (nothing noted, so a later proof re-attempts).
/// Deferred callers refuse a failure loudly (the popped proof cannot
/// regenerate); fresh proofs regenerate next apply, so their caller
/// ignores it.
enum LearnedStageOutcome {
    Terminal,
    CloneFailed,
    StatFailed,
}

/// The already-staged key for one proof, resolved in the proof's own
/// source store (the draining call's pins for fresh proofs, the
/// stashed proving pins for deferred ones): the proving file's
/// digest plus the raw observation. Store-local numeric ids never
/// enter the key (see `owned_learned_staged`). `None` when the
/// proving file carries no digest: an empty digest proves nothing
/// (two generations of one locus would share one `""` key), so
/// unhashed proofs bypass the staged set in both directions and pay
/// one duplicate/stat per attempt under the stride instead of ever
/// false-skipping.
fn owned_learn_key(source: &PinnedObjects, proof: &OwnedLearnProof) -> Option<OwnedLearnedKey> {
    let digest = source
        .summary(proof.object)
        .map(|summary| summary.sha256.to_string())
        .filter(|digest| !digest.is_empty())?;
    Some((
        digest,
        proof.module.mount_namespace,
        proof.module.key,
        proof.module.path.clone(),
    ))
}

/// One paced-out owned-learn proof held past its scan (F4): the proof
/// shell plus the proving view's retained pin (shared `Arc`, no FD
/// dup) plus the proving scan's proof-scoped pins (shared `Rc`, no
/// new FDs; the engine is tick-synchronous, so a thread-share type
/// would lie). The pin keeps the pidfd open, so a later drain names
/// the exact proving generation under credit even after the member
/// exits — a recycled pid is never named, and an exited loader
/// resolves to the finite unknown exactly as a live naming would.
/// The stashed pins keep the proven file, so the drain stages and
/// harvests from the proving namespace no matter which store the
/// draining call passes (scan-local ids never cross stores). The
/// proving view's owned-child-ness and retention are snapshotted at
/// defer time: the numeric view id may recycle before the drain, and
/// a recycled id must never drop the proof or silence its first-use
/// row. Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
/// proofs refuse loudly with counted loss instead of queueing.
struct DeferredOwnedLearn {
    proof: OwnedLearnProof,
    pin: std::sync::Arc<crate::process::PidPin>,
    scan_pins: std::rc::Rc<PinnedObjects>,
    is_direct_child: bool,
    proving_retained: bool,
}

/// How many paced-out watch proofs wait past their scan (two
/// strides of backlog). Each holds one shared pidfd pin against
/// the member's exit; past this the excess refuses loudly with
/// counted loss (never silent).
const OWNED_LEARN_DEFERRED_CAP: usize = 128;

/// Names the loader behind a run-tree proof through the proving
/// view's pidfd: the exe link is read only while the pinned
/// generation provably still lives, so an exited-and-recycled pid
/// is never named. A pin without a pidfd (start-time fallback
/// custody) or an exited loader resolves to the finite unknown.
fn loader_name_for_proving_view(view: &ProcessView) -> (Option<String>, Option<&'static str>) {
    match view.retained_pin().pidfd() {
        Ok(pidfd) => crate::fanotify::loader_exe_for_pidfd(pidfd),
        Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
    }
}

/// Scan attempts per unproven owned-tree member under watch (E1),
/// for rotation diagnostics. First-seen times live in
/// `owned_watch_seen`, which outlives rotation entries so aged-out
/// members are not re-noticed. Views are opened fresh per scan (an
/// exec between scans must not read as an exit).
struct OwnedWatchEntry {
    scans: u32,
    /// Consecutive scans that proved no provider (and were not cut
    /// short by a member exit): drives the rescan backoff, so
    /// provider-free mapping-heavy members stop burning every frame.
    unproductive: u32,
    /// Mono-ns this member is next eligible for a rescan (the backoff
    /// deadline from its last unproductive scan): `0` scans at once.
    next_eligible_ns: u64,
    /// The member's executable identity (`/proc/<pid>/exe` stat) at its
    /// last scan: an exec to a new image restarts the streak, so an
    /// interpreter's re-exec is proven promptly, not after a backoff.
    image: Option<(u64, u64)>,
}

struct LiveCandidate {
    pinned: PinnedObjects,
    modules: Vec<ReconciledModule>,
    plan: plan::AttachPlan,
    delta: plan::AttachDelta,
    views: BTreeSet<ProcessViewId>,
    corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    manifest_fallbacks: Vec<ManifestFallback>,
    selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    selection_admission: Option<PendingSelectionAdmission>,
    manifest_selection_admissions: Vec<ManifestSelectionAdmission>,
    manifest_inventory_slots: BTreeMap<plan::AttachKey, plan::Slot>,
    loader_plan_proof: Option<LoaderPlanProof>,
    exec_preservations: Vec<PreparedPreservation>,
    exec_completions: Vec<PreparedCompletedRearm>,
    /// Whether a full rebuild produced this candidate. Committing one
    /// re-establishes rebuild stability; cached, hand-built and post-build
    /// mutated candidates do not.
    built_by_full_rebuild: bool,
    /// Whether `modules` is an unchanged clone of the committed rows
    /// (the cached/unchanged paths). Committing one skips the
    /// named/held rebuild: row naming is identical, and releases and
    /// allocations maintain the held set incrementally, so the sets
    /// stay exact without a per-commit O(M+R) walk (INV-2). Any full
    /// rebuild, post-build mutation or hand-built candidate sets false.
    modules_unchanged: bool,
}

impl LiveCandidate {
    fn has_exec_receipts(&self) -> bool {
        !self.exec_preservations.is_empty() || !self.exec_completions.is_empty()
    }
}

/// Test-only clone of one pre-mutation candidate: the pins and modules an
/// entry built, as `apply_candidate` received them.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct CapturedCandidateForTest {
    pub(crate) pinned: PinnedObjects,
    pub(crate) modules: Vec<ReconciledModule>,
}

struct LoaderPlanCache {
    revision: u64,
    broad_admit: bool,
    counter_hint: bool,
    plan: plan::AttachPlan,
}

/// One Engine-minted exec rearm: a single refresh request's matched owner
/// whose rescan re-accepted the same static targets, lowered into the
/// existing detach/replace transaction because PID-bound links may be dead
/// while still recorded as attached. Global scopes carry no forced slots;
/// their marker settles with the accepted context/ordinary-delta refresh.
/// Minted only inside `Engine` from one selected request plus actual
/// custody/scope/target preparation; consumed
/// by the candidate path. No public scalar constructor, `Clone`, `Default`,
/// serialized form, or authority booleans.
struct PreparedExecRearm {
    view: ProcessViewId,
    serial: u64,
    slots: Vec<plan::Slot>,
    preservation: Option<crate::attach::PreservationReceipt>,
    completed: Option<crate::attach::CompletedRearmReceipt>,
}

struct PreparedPreservation {
    view: ProcessViewId,
    serial: u64,
    receipt: crate::attach::PreservationReceipt,
}

struct PreparedCompletedRearm {
    view: ProcessViewId,
    serial: u64,
    receipt: crate::attach::CompletedRearmReceipt,
}

/// Transient baseline for one loader transaction, never a second retained
/// history cache. Only stationary accepted publication may seed/carry a plan.
struct LoaderPlanProof {
    revision: u64,
    published_plan: plan::AttachPlan,
    discovery: render::DiscoveryEvidence,
}

struct StartPublicationSnapshot {
    plan: plan::AttachPlan,
    pinned: PinnedObjects,
    discovery: render::DiscoveryEvidence,
    modules: Vec<ReconciledModule>,
    corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    manifest_fallbacks: Vec<ManifestFallback>,
    views: BTreeSet<ProcessViewId>,
    next_selection_binding_id: Option<u64>,
    selection_bindings: BTreeMap<u64, SelectionBindingFact>,
    selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
}

/// What one `apply_candidate` actually did. `committed` used to conflate all
/// three, so a preflight refusal and a conservative post-mutation retirement
/// both spoke with an accepted candidate's authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ApplyDisposition {
    /// Nothing was mutated: canonical identity, plan, and links are unchanged,
    /// and every retry intent the candidate would have consumed is retained.
    #[default]
    Refused,
    /// The original static ownership is retiring on the Session worker. Only
    /// its historical inactive prefix is published; all retry intent survives.
    Deferred,
    /// Links were mutated and the Engine kept a cleaned, conservatively retired
    /// state. It consumed its retry intent but owns no positive follow-up.
    ConservativeRetirement,
    /// The candidate became the Engine's exact current state. Only this may
    /// authorize positive provider/history facts, pause completeness, dynamic
    /// export work, and loader follow-up.
    Accepted,
}

fn candidate_publication_disposition(retired: bool, publication: &Result<()>) -> ApplyDisposition {
    if retired || publication.is_err() {
        ApplyDisposition::ConservativeRetirement
    } else {
        ApplyDisposition::Accepted
    }
}

#[derive(Default)]
struct ApplyOutcome {
    disposition: ApplyDisposition,
    changed: bool,
    stale_views: BTreeSet<ProcessViewId>,
    missing_contexts: Vec<LoaderContextId>,
    static_completions: Vec<(BTreeSet<PinnedTimingKey>, Option<u64>)>,
    static_failures: BTreeSet<PinnedTimingKey>,
    newly_rejected_keys: BTreeSet<ObjectKey>,
    selection_authorized: bool,
    /// Inventory newcomers (`extra_views`) this apply left unpublished: none
    /// of their pins, modules or links were committed (U-07).
    unpublished_views: BTreeSet<ProcessViewId>,
    /// A detach failed and the apply blocked additions for the cycle
    /// (PD-T3-1): the one-shot retire/replace detach, a partial new-slot
    /// cleanup detach, or a replacement detach — before or after any link
    /// mutation. Loader arming reads this to keep loud cleanup failures
    /// on the record path instead of misreading an accepted close as a
    /// silent sibling denial.
    detach_failed: bool,
    /// The apply refused via the proven-exit silent abort (stale only by
    /// dead views, empty delta): nothing mutated, nothing marked. A loader
    /// arm denied only by this abort defers to a re-arm instead of
    /// recording an unbound context.
    silent_proven_exit_abort: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiscoveryBatchOutcome {
    pub(crate) changed: bool,
    pub(crate) required_complete: bool,
}

/// Outcome of one between-frames backlog opportunity: whether dispatch
/// changed engine state (`changed`, the same resync signal a frame's batch
/// outcome carries), whether the pass moved work forward at all
/// (`progressed`: fresh acquisition, retained-queue shrinkage through
/// dispatch, a selected pressure attempt, or a state change), and whether
/// more backlog remains after it (`pending`). The run loop sleeps nothing
/// only when work remains *and* the pass progressed; a no-progress
/// pending outcome returns to the normal readiness wait instead of
/// hot-looping a stuck clock/capacity condition. A parked rotation reads
/// back through `pending`, never as a separate loop signal. Pure queue
/// cycling — a take or pull shed back whole — is not progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BacklogOutcome {
    pub(crate) changed: bool,
    pub(crate) progressed: bool,
    pub(crate) pending: bool,
}

/// One graph credit's leaf budget (system scale): a cursor phase spends up
/// to this many leaf units per credit. Native calls stay `work = 1`.
pub(crate) const GRAPH_STRIDE: usize = 64;

/// Carrier rows one assembly retires: at most one stride, however
/// many accumulated while absence was unproven. Each drop closes its
/// carrier-only file at the commit swap (INV-2: closes are slow
/// work), so the bound keeps closes per assembly to one stride; the
/// rest ride and re-evaluate next tick.
const CARRIED_RETIRE_PER_ASSEMBLY: usize = GRAPH_STRIDE;

/// How long a graph tolerates a no-witness native wait that observes no
/// release before it takes the finite incomplete stop (§1.9): stay-`Pending`
/// native polls and the owed ticket cancel share this one deadline. A
/// wedged worker never releases, while a healthy retirement always closes
/// within seconds. Poll counts cannot bound a healthy drain (a tight driver
/// spins thousands of polls while the worker closes), and no production
/// constant bounds retirement-close time, so this borrows the inventory
/// preparation window: a bounded phase that cannot complete in 30 s fails
/// closed rather than hanging the stop. The trip outcome is the existing
/// disclosed incomplete stop, never a silent one.
const GRAPH_NATIVE_POLL_WEDGE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Wall-time bound on the expected-target-exit wait: after the named
/// target's exit is proven and the latch arms
/// (`arm_expected_target_exit`), the capture ends when pending retirement
/// cleanup drains — but a cleanup that stays queued (a conservative
/// candidate that never applies, loader ids that never drain) must not
/// hold a `profile --pid` capture open until Ctrl-C. When the armed wait
/// makes no drain progress for this long, the latch trips with a named
/// PARTIAL reason and keeps the calls collected so far. Mirrors
/// `JOINT_FINISH_NO_PROGRESS_TIMEOUT`: the same 6 s value, kept equal so
/// every terminal no-progress wait in the stop path ends on the one
/// established wedge horizon instead of inventing a second magic number.
/// Engine-local because the joint constant lives behind private inventory
/// modules this file cannot name.
const EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(6);

/// Blocking-set fingerprint behind the expected-target-exit no-progress
/// clock: one entry per all-clear conjunct in
/// `finalize_expected_target_exit`. The stored snapshot is a per-field
/// low-water mark kept since the last clock reset: any entry dropping
/// below its mark is drain progress and restarts the clock with the marks
/// set to the current snapshot. An out-and-back cycle that never drops
/// below its marks is a stall and trips. The three progress signals are:
/// a retirement settled (`views`, `retirement_intents` or
/// `pending_retirements` shrank, or `ended_pid_retirement` cleared); a
/// loader id cleared (`loader_registry.ids_for_view` shrank); a parked
/// record finalized (`pending_rejected_keys` or
/// `pending_discovery_records` shrank, or
/// `terminal_journal`/`terminal_batch` cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedTargetExitBlocked {
    views: usize,
    intents: usize,
    retirements: usize,
    ended: bool,
    rejected: usize,
    loader_ids: usize,
    journal: bool,
    batch: bool,
    records: usize,
}

impl ExpectedTargetExitBlocked {
    /// The empty blocking set: every all-clear conjunct clear. The
    /// all-clear compares the snapshot against this, so the two lists
    /// cannot drift apart.
    const CLEAR: Self = Self {
        views: 0,
        intents: 0,
        retirements: 0,
        ended: false,
        rejected: 0,
        loader_ids: 0,
        journal: false,
        batch: false,
        records: 0,
    };

    /// True when any blocking entry dropped below its low-water mark in
    /// `previous`: the drain moved, even if another entry grew (newly
    /// queued work never erases observed progress).
    fn drained_since(&self, previous: &Self) -> bool {
        self.views < previous.views
            || self.intents < previous.intents
            || self.retirements < previous.retirements
            || (previous.ended && !self.ended)
            || self.rejected < previous.rejected
            || self.loader_ids < previous.loader_ids
            || (previous.journal && !self.journal)
            || (previous.batch && !self.batch)
            || self.records < previous.records
    }
}

/// Fixed accounting limit for the Engine's dedicated collected-graph pool.
/// Measured system-scale peak is 211,743,432 bytes (~202 MiB), which sits
/// in the 192–288 MiB band and therefore selects 384 MiB (recorded with
/// the T4c-2 sizing numbers).
const COLLECTED_GRAPH_POOL_BYTES: usize = 384 * 1024 * 1024;

/// Fixed accounting limit for the Engine's dedicated counter pool. It funds
/// one capture's terminal hold, keepalive, stages and reads under the same
/// envelope the growth cells prove at 512 MiB; the sizing test pins the
/// terminal, envelope and read legs at the host CPU count.
pub(crate) const COUNTER_POOL_BYTES: usize = 512 * 1024 * 1024;

/// Shared floor for synthetic test PIDs: above the 64-bit PID_MAX_LIMIT
/// (4,194,304), so no real process ID can ever collide with the fake
/// range no matter where the host PID allocator sits.
#[cfg(test)]
pub(crate) const FAKE_PID_FLOOR: u32 = 5_000_000;

/// Lap tracker for pending leader-exit assessments at Q (R-26 N1/OD-12).
/// `dirty` when a record queued a new assessment mid-lap, `at_q` while every
/// call of the lap observed transport at Q, `clean` counting consecutive
/// clean passes. A write-off needs two.
#[derive(Debug, Default)]
struct AssessmentLap {
    dirty: bool,
    at_q: bool,
    clean: u8,
}

/// Terminal-graph phases (§1.6). T4 owns Intake and the I1 error rows of the
/// native phases; Freeze..Plan is T4a's, Handoff..Done is T4b's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphPhase {
    Intake,
    Freeze,
    Selection,
    Pins,
    RawCopy,
    RebindAuth,
    Rebind,
    Plan,
    Facts,
    Handoff,
    RemovedCopy,
    NativePrepare,
    NativeBegin,
    NativePoll,
    Install,
    Consume,
    Reclaim,
    Done,
}

/// Terminal-graph verdicts (§1.9). `Closed` is set by T4b's native flow.
#[allow(dead_code)] // Closed is consumed by T4b.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Closed,
    RefusedUntouched,
    RefusedRetained,
}

/// What one graph credit did. Returned by value: the step never fails (§1.9).
#[derive(Debug, Default)]
struct GraphService {
    changed: bool,
    progressed: bool,
    named_generation_lost: bool,
}

/// Installed backing of one completed graph (T4b Install step 4).
#[allow(dead_code)] // Consumed by T4b.
struct GraphBacking {
    pins: InstalledPinsBacking,
    modules: InstalledModulesBacking,
    plan: plan::InstalledPlanBacking,
    storage: Option<ResourceLease>,
    /// Leases paying for the Facts maps Install made live (claims,
    /// tables, corroboration, fallbacks, skips). Charged while this
    /// backing is canonical; released when the retired handoff reclaims.
    facts: Vec<ResourceLease>,
}

/// Raw scanned-module copy cursor (§1.6): exact-capacity clone of one
/// `ScannedModule` per stepped pass. Every `Vec`/`String` is built with
/// `with_capacity(source.len())`; each step clones one element (export,
/// interface, entry, skip) or up to 4096 null entries. The cursor resets
/// between modules.
struct ScannedModuleCopy {
    table: usize,
    item: usize,
    stage: u8,
}

impl ScannedModuleCopy {
    fn new() -> Self {
        Self {
            table: 0,
            item: 0,
            stage: 0,
        }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// module is fully copied, resetting for the next module.
    fn step(&mut self, source: &ScannedModule, rows: &mut Vec<ScannedModule>) -> bool {
        match self.stage {
            // Base shell: scalars plus exact-capacity vectors.
            0 => {
                rows.push(ScannedModule {
                    // The copy is the same observation: attempt-ness
                    // travels with it (unlike finished-ness, which a
                    // partial copy cannot claim).
                    table_decode_attempted: source.table_decode_attempted,
                    // The copy inherits the observation's key-global
                    // proof (like its mapped identity below).
                    key_is_identity: source.key_is_identity,
                    module_hint: source.module_hint.clone(),
                    mapped_identity: source.mapped_identity,
                    view: source.view,
                    mount_namespace: source.mount_namespace,
                    key: source.key,
                    double_loaded: source.double_loaded,
                    same_file_loads: source.same_file_loads,
                    pre_copy_up: source.pre_copy_up,
                    path: exact_owned_string(&source.path),
                    tables_scan_finished: false,
                    // The decode stop verdict travels: it is the source
                    // observation's own stop/exhaustion/refusal verdict,
                    // not a claim about this copy's completeness.
                    tables_decode_stopped: source.tables_decode_stopped,
                    decoder_abi: source.decoder_abi,
                    exports: Vec::with_capacity(source.exports.len()),
                    tables: Vec::with_capacity(source.tables.len()),
                    interfaces: Vec::with_capacity(source.interfaces.len()),
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Exports, one per step.
            1 => {
                if let Some(text) = source.exports.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .exports
                        .push(exact_owned_string(text));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 2;
                    false
                }
            }
            // Interfaces, one per step.
            2 => {
                if let Some(face) = source.interfaces.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .interfaces
                        .push(ScannedInterface {
                            index: face.index,
                            name_class: face.name_class,
                            name_lossy: face
                                .name_lossy
                                .as_ref()
                                .map(|name| exact_owned_string(name)),
                            name_private: face.name_private.as_ref().map(|bytes| {
                                let mut owned = Vec::with_capacity(bytes.len());
                                owned.extend_from_slice(bytes);
                                owned
                            }),
                            flags: face.flags,
                            table: face.table,
                        });
                    self.item += 1;
                    false
                } else {
                    self.table = 0;
                    self.stage = 3;
                    false
                }
            }
            // Table shell.
            3 => {
                if let Some(table) = source.tables.get(self.table) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .push(ScannedTable {
                            version: table.version,
                            walk: table.walk,
                            entries: Vec::with_capacity(table.entries.len()),
                            null_entries: Vec::with_capacity(table.null_entries.len()),
                            unpinned: Vec::with_capacity(table.unpinned.len()),
                            address: table.address,
                            file_offset: table.file_offset,
                            live_return: table.live_return,
                            manifest_supported: table.manifest_supported,
                            extension_impossible: table.extension_impossible,
                        });
                    self.item = 0;
                    self.stage = 4;
                    false
                } else {
                    self.table = 0;
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
            // Entries, one per step.
            4 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(entry) = table.entries.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .entries
                        .push(ScannedEntry {
                            name: entry.name,
                            object: entry.object,
                            object_path: exact_owned_string(&entry.object_path),
                            file_offset: entry.file_offset,
                        });
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 5;
                    false
                }
            }
            // Null entries, up to 4096 per step.
            5 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                let end = (self.item + 4096).min(table.null_entries.len());
                rows.last_mut()
                    .expect("the shell row is pushed at stage 0")
                    .tables
                    .last_mut()
                    .expect("the table shell is pushed at stage 3")
                    .null_entries
                    .extend_from_slice(&table.null_entries[self.item..end]);
                if end < table.null_entries.len() {
                    self.item = end;
                    false
                } else {
                    self.item = 0;
                    self.stage = 6;
                    false
                }
            }
            // Unpinned skips, one per step.
            _ => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(skip) = table.unpinned.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .unpinned
                        .push(Skipped {
                            subject: exact_owned_string(&skip.subject),
                            reason: exact_owned_string(&skip.reason),
                        });
                    self.item += 1;
                    false
                } else {
                    self.table += 1;
                    self.stage = 3;
                    false
                }
            }
        }
    }
}

/// Exact-capacity string clone: capacity always equals length.
fn exact_owned_string(source: &str) -> String {
    let mut owned = String::with_capacity(source.len());
    owned.push_str(source);
    owned
}

/// Removed-slot copy cursor (§1.6): exact-capacity clone of one plan
/// [`Slot`](plan::Slot) per stepped pass. Scalars, the object path and
/// both id vectors are copied first (vectors sized exact, module ids
/// extended whole — `Copy` scalars the measure charges as one array);
/// then one name per step. The cursor resets between slots.
struct SlotCopy {
    item: usize,
    stage: u8,
}

impl SlotCopy {
    fn new() -> Self {
        Self { item: 0, stage: 0 }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// slot is fully copied, resetting for the next slot.
    fn step(&mut self, source: &plan::Slot, rows: &mut Vec<plan::Slot>) -> bool {
        match self.stage {
            // Shell: scalars plus exact vectors, module ids whole.
            0 => {
                let mut module_ids = Vec::with_capacity(source.module_ids.len());
                module_ids.extend_from_slice(&source.module_ids);
                rows.push(plan::Slot {
                    index: source.index,
                    descriptor_index: source.descriptor_index,
                    object: source.object,
                    object_path: exact_owned_string(&source.object_path),
                    file_offset: source.file_offset,
                    names: Vec::with_capacity(source.names.len()),
                    aliased: source.aliased,
                    semantics: source.semantics,
                    semantic_authorized: source.semantic_authorized,
                    semantic_ambiguous: source.semantic_ambiguous,
                    fork_safe: source.fork_safe,
                    module_ids,
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Names, one per step.
            _ => {
                if let Some(name) = source.names.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .names
                        .push(exact_owned_string(name));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
        }
    }
}

/// Generous per-entry B-tree node share for Facts map/set buffers, in
/// bytes on top of the entry's own size. It covers the amortized node
/// header plus allocation padding; actual nodes hold about eleven
/// entries each.
const FACTS_TREE_ENTRY_OVERHEAD: usize = 128;

/// Generous byte bound for one lowering refusal reason. Reasons are
/// produced at lowering time, so only their count is measured; every
/// `add_selection_table` refusal in plan.rs is well under this.
const FACTS_REFUSAL_REASON_BOUND: usize = 512;

/// One `live_candidate_with_pending` row per step (§1.8). Each row
/// writes only graph buffers, preallocated from a measured bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FactsStep {
    Overlay,
    BindingSkips,
    SelectionLowering,
    ObjectSkips,
    Corroboration,
    Fallbacks,
    Claims,
    Tables,
    Done,
}

/// Corroboration facts staged across the Facts phase (§1.8). Every
/// buffer is measured, reserved and filled strided; `storage` holds one
/// lease per reservation. Index buffers (`module_by_object`,
/// `module_objects`, `live_views`, `module_provider_objects`,
/// `slot_index`) keep per-entry work logarithmic.
struct CollectedFacts {
    step: FactsStep,
    substep: u8,
    index: usize,
    measured: bool,
    measure_bytes: usize,
    skips: VecDeque<Skipped>,
    table_skips: VecDeque<Skipped>,
    plan_skipped: VecDeque<Skipped>,
    corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    fallbacks: Vec<ManifestFallback>,
    invalidated_modules: BTreeSet<plan::ModuleId>,
    invalidated_fallbacks: BTreeSet<(u32, u32)>,
    claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    drop_tables: BTreeSet<SelectionTableKey>,
    active_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    drop_claims: Vec<SelectionClaimKey>,
    drop_cursor: Option<SelectionClaimKey>,
    claims_cursor: Option<SelectionClaimKey>,
    tables_cursor: Option<SelectionTableKey>,
    dedup: BTreeSet<(String, String)>,
    plan_dedup: BTreeSet<(String, String)>,
    module_by_object: BTreeMap<PinnedObjectId, (usize, u8)>,
    module_objects: BTreeSet<PinnedObjectId>,
    live_views: BTreeSet<ProcessViewId>,
    module_provider_objects: BTreeMap<(ProcessViewId, PinnedTimingKey), PinnedObjectId>,
    slot_index: BTreeMap<plan::AttachKey, usize>,
    active_keys: BTreeSet<plan::AttachKey>,
    scratch: Option<plan::AttachPlan>,
    scratch_manifest: usize,
    scratch_table: usize,
    scratch_storage: Option<ResourceLease>,
    storage: Vec<ResourceLease>,
    /// Leases paying for buffers Install makes live (claims, tables,
    /// corroboration, fallbacks, skips). They move into the installed
    /// backing at Install step 4; `storage` keeps the graph-private
    /// index leases until their Reclaim step drains them.
    live_storage: Vec<ResourceLease>,
}

impl CollectedFacts {
    fn new() -> Self {
        Self {
            step: FactsStep::Overlay,
            substep: 0,
            index: 0,
            measured: false,
            measure_bytes: 0,
            skips: VecDeque::new(),
            table_skips: VecDeque::new(),
            plan_skipped: VecDeque::new(),
            corroboration: Vec::new(),
            fallbacks: Vec::new(),
            invalidated_modules: BTreeSet::new(),
            invalidated_fallbacks: BTreeSet::new(),
            claims: BTreeMap::new(),
            tables: BTreeMap::new(),
            drop_tables: BTreeSet::new(),
            active_tables: BTreeMap::new(),
            drop_claims: Vec::new(),
            drop_cursor: None,
            claims_cursor: None,
            tables_cursor: None,
            dedup: BTreeSet::new(),
            plan_dedup: BTreeSet::new(),
            module_by_object: BTreeMap::new(),
            module_objects: BTreeSet::new(),
            live_views: BTreeSet::new(),
            module_provider_objects: BTreeMap::new(),
            slot_index: BTreeMap::new(),
            active_keys: BTreeSet::new(),
            scratch: None,
            scratch_manifest: 0,
            scratch_table: 0,
            scratch_storage: None,
            storage: Vec::new(),
            live_storage: Vec::new(),
        }
    }

    /// Advance to the next row with a fresh measure/fill cursor.
    fn advance(&mut self, step: FactsStep) {
        self.step = step;
        self.substep = 0;
        self.index = 0;
        self.measured = false;
        self.measure_bytes = 0;
        self.drop_cursor = None;
        self.claims_cursor = None;
        self.tables_cursor = None;
    }
}

/// Byte bound for one skip record with already-measured strings.
fn facts_skip_bound(subject_len: usize, reason_len: usize) -> Option<usize> {
    std::mem::size_of::<Skipped>()
        .checked_add(subject_len)?
        .checked_add(reason_len)?
        .checked_add(OWNED_ALLOCATION_PADDING)
}

/// Byte bound for one corroboration entry over `objects` object ids.
fn facts_corroboration_entry_bound(objects: usize) -> Option<usize> {
    let set = objects.checked_mul(
        std::mem::size_of::<PinnedObjectId>().checked_add(FACTS_TREE_ENTRY_OVERHEAD * 2)?,
    )?;
    std::mem::size_of::<(BTreeSet<PinnedObjectId>, &'static str)>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(set)
}

/// Byte bound for one fallback entry with measured proof parts.
fn facts_fallback_entry_bound(tables: usize, targets: usize) -> Option<usize> {
    let tables = tables.checked_mul(std::mem::size_of::<BoundTableProof>())?;
    let targets = targets.checked_mul(
        std::mem::size_of::<RequiredTarget>()
            .checked_add(std::mem::size_of::<usize>())?
            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
    )?;
    std::mem::size_of::<ManifestFallback>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(tables)?
        .checked_add(targets)
}

/// Fixed allowance for one timing key's heap strings. The key's sha
/// field is private to identity.rs; a hex sha is 64 bytes, so 256 is a
/// generous bound, documented here instead of measured.
const FACTS_TIMING_KEY_STRINGS: usize = 256;

/// Byte bound for one claim entry with a measured path.
fn facts_claim_entry_bound(path_len: usize) -> Option<usize> {
    std::mem::size_of::<SelectionClaimKey>()
        .checked_add(std::mem::size_of::<SelectionClaim>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(path_len)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}

/// Byte bound for one table entry with measured target strings.
fn facts_table_entry_bound(targets_bytes: usize) -> Option<usize> {
    std::mem::size_of::<SelectionTableKey>()
        .checked_add(std::mem::size_of::<SelectionTableFact>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(targets_bytes)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}

/// View/batch retirement cursor for Consume (§1.7). `row` stays reserved
/// (the retire loop repeats across credits until its row completes).
struct ConsumeCursor {
    step: u8,
    after_view: Option<ProcessViewId>,
    after_binding: Option<u64>,
    after_key: Option<ObjectKey>,
    #[allow(dead_code)] // Reserved: the retire loop repeats across credits.
    row: u8,
    pending_views: PendingViewRetirements,
}

impl ConsumeCursor {
    fn new() -> Self {
        Self {
            step: 0,
            after_view: None,
            after_binding: None,
            after_key: None,
            row: 0,
            pending_views: PendingViewRetirements::new(),
        }
    }
}

/// The bounded terminal graph over the Engine's retained originals (§1.6).
/// T4 owns the skeleton, Intake and the I1 error rows of the native phases;
/// the cursor bodies are T4a (Freeze..Plan), T4b (Handoff..Done) and T5.
#[allow(dead_code)] // Cursor fields consumed by T4a/T4b.
struct CollectedGraph {
    phase: GraphPhase,
    _storage: ResourceLease,
    intake_after: Option<ProcessViewId>,
    unproven: u32,
    epoch: u64,
    pins_revision: u64,
    plan_slots: usize,
    sel_count: (usize, usize),
    sel_storage: Option<ResourceLease>,
    sel_retired: BTreeSet<ProcessViewId>,
    sel_rejected: BTreeSet<ObjectKey>,
    sel_after_view: Option<ProcessViewId>,
    sel_after_key: Option<ObjectKey>,
    selection: Option<ConservativePinSelection>,
    pins: PinnedConservativeCursor,
    raw_index: usize,
    raw_included: usize,
    raw_measure: Option<ScannedInputMeasure>,
    raw_copy: Option<ScannedModuleCopy>,
    raw_rows: Vec<ScannedModule>,
    raw_storage: Option<ResourceLease>,
    raw: Option<RetainedScannedInputs>,
    auth_index: usize,
    auth_set: BTreeSet<ProcessViewId>,
    auth_storage: Option<ResourceLease>,
    auth_retired_after: Option<ProcessViewId>,
    rebind_authority: Option<ClaimAuthority>,
    rebind: ScannedRebindCursor,
    plan: plan::ConservativePlanCursor,
    facts: CollectedFacts,
    handoff: Option<Box<RetiredFileHandoff>>,
    backing_storage: Option<ResourceLease>,
    removed_index: usize,
    removed_included: usize,
    removed_measure: Option<RetainedInputMeasure>,
    removed_copy: Option<SlotCopy>,
    removed_rows: Vec<plan::Slot>,
    removed_storage: Option<ResourceLease>,
    removed: Option<RetainedRetirementInput>,
    ticket: Option<CollectedRetirementTicket>,
    mutated: bool,
    native_poll_since: Option<std::time::Instant>,
    native_cancel_since: Option<std::time::Instant>,
    native_cancel_owed: bool,
    deferral_done: bool,
    partial_deferred: bool,
    installed: bool,
    install_step: u8,
    install_index: usize,
    install_invalidated: bool,
    retired_backing: Option<Box<GraphBacking>>,
    old_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    old_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    old_corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    old_fallbacks: Vec<ManifestFallback>,
    consume: ConsumeCursor,
    reclaim_step: u8,
    reclaim_forgotten: bool,
    verdict: Option<Verdict>,
    first_error: Option<String>,
    partial_noted: bool,
    retained_error: Option<anyhow::Error>,
}

impl CollectedGraph {
    fn new(storage: ResourceLease) -> Self {
        Self {
            phase: GraphPhase::Intake,
            _storage: storage,
            intake_after: None,
            unproven: 0,
            epoch: 0,
            pins_revision: 0,
            plan_slots: 0,
            sel_count: (0, 0),
            sel_storage: None,
            sel_retired: BTreeSet::new(),
            sel_rejected: BTreeSet::new(),
            sel_after_view: None,
            sel_after_key: None,
            selection: None,
            pins: PinnedConservativeCursor::new(),
            raw_index: 0,
            raw_included: 0,
            raw_measure: None,
            raw_copy: None,
            raw_rows: Vec::new(),
            raw_storage: None,
            raw: None,
            auth_index: 0,
            auth_set: BTreeSet::new(),
            auth_storage: None,
            auth_retired_after: None,
            rebind_authority: None,
            rebind: ScannedRebindCursor::new(),
            plan: plan::ConservativePlanCursor::new(),
            facts: CollectedFacts::new(),
            handoff: None,
            backing_storage: None,
            removed_index: 0,
            removed_included: 0,
            removed_measure: None,
            removed_copy: None,
            removed_rows: Vec::new(),
            removed_storage: None,
            removed: None,
            ticket: None,
            mutated: false,
            native_poll_since: None,
            native_cancel_since: None,
            native_cancel_owed: false,
            deferral_done: false,
            partial_deferred: false,
            installed: false,
            install_step: 0,
            install_index: 0,
            install_invalidated: false,
            retired_backing: None,
            old_claims: BTreeMap::new(),
            old_tables: BTreeMap::new(),
            old_corroboration: Vec::new(),
            old_fallbacks: Vec::new(),
            consume: ConsumeCursor::new(),
            reclaim_step: 0,
            reclaim_forgotten: false,
            verdict: None,
            first_error: None,
            partial_noted: false,
            retained_error: None,
        }
    }
}

type BatchStart =
    std::result::Result<Vec<QueuedDiscoveryRecord>, (anyhow::Error, Vec<QueuedDiscoveryRecord>)>;

fn begin_discovery_batch(
    records: Vec<QueuedDiscoveryRecord>,
    predispatch: Result<()>,
) -> BatchStart {
    match predispatch {
        Ok(()) => Ok(records),
        Err(error) => Err((error, records)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordRejection {
    ExportNoRetainedView,
    ExportNoLowerableOwner,
    SelectionUnattributed,
    LoaderMissingCounterAuthority,
    LoaderInvalidContext,
    LoaderNoRetainedView,
    LoaderUnknownContext,
    LoaderMissingMapping,
    LoaderMismatchedMapping,
    LoaderPinnedIdentityMismatch,
    LoaderValidationFailure,
    UnknownKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryRecordOutcome {
    Applied {
        changed: bool,
        required_complete: bool,
    },
    Rejected(RecordRejection),
    TerminalSelectionHandoff {
        view: ProcessViewId,
        owner: LoaderContextId,
    },
    /// A live publication that waited for library handles: nothing was
    /// applied, and the record pass restores the untouched record plus
    /// the unprocessed rest at the head of the pending FIFO.
    HandlesDeferred,
    /// A validated loader scan that waited for library handles:
    /// nothing was committed, and the caller re-parks only its own
    /// context (a catch-up service re-queues the key; a record handler
    /// re-inserts its resolving stamps or restores its record).
    LoaderScanDeferred,
}

impl DiscoveryRecordOutcome {
    fn applied(changed: bool, required_complete: bool) -> Self {
        Self::Applied {
            changed,
            required_complete,
        }
    }

    fn changed(self) -> bool {
        match self {
            Self::Applied { changed, .. } => changed,
            Self::Rejected(_)
            | Self::TerminalSelectionHandoff { .. }
            | Self::HandlesDeferred
            | Self::LoaderScanDeferred => false,
        }
    }

    fn required_complete(self) -> bool {
        matches!(
            self,
            Self::Applied {
                required_complete: true,
                ..
            } | Self::TerminalSelectionHandoff { .. }
        )
    }
}

struct PauseClosure {
    required_complete: bool,
}

/// Who owns a view's manifest getter hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetterOwner {
    /// The view's unique attached loader context, or its view-owned id.
    Context(LoaderContextId),
    /// The group is ending: no hook is needed.
    Ending,
    /// A gated dynamic view: its loader arms on the requested next scan.
    AwaitLoader,
}

/// Why a no-unique-loader-context row was filed for one view (typed so
/// capture-end settlement never confuses the transient arm-not-landed
/// race, which a later unique attach resolves, with an ambiguity,
/// which never settles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderContextGapCause {
    /// No attached context existed and no deferred re-arm was owed: the
    /// arm had simply not landed when the attach ran.
    MissingContext,
    /// Two or more attached contexts: attribution is impossible, never
    /// retried, and never settled by a later collapse.
    Ambiguous,
}

/// Which attach filed the row. Each subject's row withdraws
/// independently: a settled export row leaves an unsettled getter row
/// (and vice versa) standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LoaderContextGapSubject {
    Export,
    ManifestGetter,
}

/// One owed no-context filing: the view allocation that filed, why, and
/// which row it owns. A reused numeric id never matches another
/// generation's allocation.
#[derive(Clone)]
struct LoaderContextGapOwed {
    view: ProcessViewId,
    admission: ViewAdmission,
    cause: LoaderContextGapCause,
    subject: LoaderContextGapSubject,
}

/// The settlement cause for a filing resolution. Only a missing context
/// may later settle; every other resolution (ambiguity today, any
/// future filing variant) stays permanent (fail-closed).
fn loader_context_gap_cause(resolution: LoaderAttachResolution) -> LoaderContextGapCause {
    match resolution {
        LoaderAttachResolution::NoneNoContext => LoaderContextGapCause::MissingContext,
        _ => LoaderContextGapCause::Ambiguous,
    }
}

/// Why a view has no manifest getter owner (typed so callers never match
/// the filing text to decide retry vs file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GetterNoOwner {
    /// Zero or ambiguous attached contexts (see [`LoaderAttachResolution`]).
    NoUniqueContext,
    /// The loader could not be identified from maps/exe.
    LoaderUnidentifiable,
    /// The view-owned attach-owner ID space was exhausted.
    IdsExhausted,
}

/// Typed loader-attach resolution for one view (fail-closed): the single
/// decision shared by refreshed-export and manifest-getter attach, so the
/// two sites cannot diverge. Only [`LoaderAttachResolution::NoneDeferredRearm`]
/// may retry, and only while its typed re-arm mark is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderAttachResolution {
    /// Exactly one attached, non-tombstoned loader context: attach under it.
    Unique(LoaderContextId),
    /// Registry empty for the view and its queued refresh carries the typed
    /// deferred re-arm mark for this view: the re-arm resolves it next pass.
    NoneDeferredRearm,
    /// No attached context and no deferred re-arm owed (registry empty
    /// without a mark, or non-empty with none attached): file the gap.
    NoneNoContext,
    /// Two or more attached contexts with `n` counted: ambiguous, file.
    Ambiguous(usize),
}

impl PauseClosure {
    fn new(additions_allowed: bool) -> Self {
        Self {
            required_complete: additions_allowed,
        }
    }

    fn observe_apply(&mut self, outcome: &ApplyOutcome) {
        self.required_complete &= outcome.required_complete();
    }

    fn fail(&mut self) {
        self.required_complete = false;
    }

    fn required_complete(&self) -> bool {
        self.required_complete
    }
}

impl ApplyOutcome {
    fn accepted(&self) -> bool {
        self.disposition == ApplyDisposition::Accepted
    }

    fn refused(&self) -> bool {
        self.disposition == ApplyDisposition::Refused
    }

    fn retains_intent(&self) -> bool {
        self.refused() || self.disposition == ApplyDisposition::Deferred
    }

    fn required_complete(&self) -> bool {
        self.accepted()
            && self.stale_views.is_empty()
            && self.missing_contexts.is_empty()
            && self.static_failures.is_empty()
    }

    fn record_completions(
        &mut self,
        slots: &[plan::Slot],
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        completed: Vec<(u32, Option<u64>)>,
    ) {
        for (index, timestamp) in completed {
            if let Some(slot) = slots.iter().find(|slot| slot.index == index) {
                self.static_completions.push((
                    slot.module_ids
                        .iter()
                        .filter_map(|module| owners.get(module).cloned())
                        .collect(),
                    timestamp,
                ));
            }
        }
    }
}

#[derive(Default)]
struct CandidateAdmission {
    stale_views: BTreeSet<ProcessViewId>,
    missing_contexts: Vec<LoaderContextId>,
    targets_ok: bool,
    newly_rejected_keys: BTreeSet<ObjectKey>,
}

impl CandidateAdmission {
    fn refuses_candidate(&self) -> bool {
        !self.targets_ok || !self.stale_views.is_empty() || !self.missing_contexts.is_empty()
    }

    fn requires_conservative_apply(&self, mutation_started: bool) -> bool {
        mutation_started && self.refuses_candidate()
    }
}

#[derive(Clone, Copy)]
enum InventoryDiagnosticPass {
    First,
    Final,
}

#[cfg(feature = "h6-reexec-diagnostic")]
impl InventoryDiagnosticPass {
    fn candidate_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::CandidateFirst,
            Self::Final => DiagnosticPhase::CandidateFinal,
        }
    }

    fn admission_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::AdmissionFirst,
            Self::Final => DiagnosticPhase::AdmissionFinal,
        }
    }
}

fn inventory_candidate_observed<T>(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.candidate_phase(),
        _counts(),
        operation,
        |result: &Result<T>| {
            if result.is_ok() {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Error
            }
        }
    )
}

fn inventory_admission_observed(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> CandidateAdmission,
) -> CandidateAdmission {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.admission_phase(),
        _counts(),
        operation,
        |result: &CandidateAdmission| {
            if result.refuses_candidate() {
                DiagnosticOutcome::Refused
            } else {
                DiagnosticOutcome::Ok
            }
        }
    )
}

#[derive(Clone)]
struct DynamicExportWork {
    context: LoaderContextId,
    module: Option<PinnedTimingKey>,
    object: PinnedObjectId,
    file_offset: u64,
    cookie: u64,
    abi: HookAbi,
    already_attached: bool,
    selection_binding: Option<SelectionBindingFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionCoverageState {
    Uncovered,
    OwnedPending(NonZeroU64),
    OwnedOpen(NonZeroU64),
    OwnedClosed(NonZeroU64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionCoverageVerdict {
    Observed,
    ObservedUncovered,
    AbsentCovered,
    AbsentUncovered,
}

impl SelectionCoverageState {
    fn invalidate(&mut self) {
        *self = Self::Uncovered;
    }

    fn retire(&mut self) {
        if !matches!(self, Self::OwnedClosed(_)) {
            *self = Self::Uncovered;
        }
    }

    fn open(&mut self) {
        if let Self::OwnedPending(generation) = *self {
            *self = Self::OwnedOpen(generation);
        }
    }

    fn close_naturally(&mut self) {
        match *self {
            Self::OwnedOpen(generation) => *self = Self::OwnedClosed(generation),
            Self::OwnedPending(_) => *self = Self::Uncovered,
            Self::Uncovered | Self::OwnedClosed(_) => {}
        }
    }

    fn silently_covered(self) -> bool {
        matches!(self, Self::OwnedOpen(_) | Self::OwnedClosed(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelectionBindingFact {
    id: u64,
    context: LoaderContextId,
    view: ProcessViewId,
    object: PinnedObjectId,
    file_offset: u64,
    hook_id: u32,
    abi: HookAbi,
    attached: bool,
    retired: bool,
    provider: plan::ModuleId,
    observed: bool,
    coverage: SelectionCoverageState,
}

#[derive(Clone)]
struct CountOnlySeedWork {
    object: PinnedObjectId,
    object_path: String,
    file_offset: u64,
}

struct CollectedExportWork {
    dynamic: Vec<DynamicExportWork>,
    count_only_seeds: Vec<CountOnlySeedWork>,
    required_seed_complete: bool,
}

/// Whether a count-only seed names a proxy closure array awaiting
/// publication: deliberately unadmitted (0 published tables), so the
/// seed can hook nothing. Skipping such a seed is benign — the closure
/// gap already discloses the non-coverage — while failing the batch
/// over it would kill pause protection for the whole capture (a
/// short-lived tool then captures 0 calls). Anything else (admitted
/// providers, unknown objects, non-closure refusals) keeps the exact
/// owner requirement.
fn seed_object_is_unadmitted_closure(plan: &plan::AttachPlan, seed: &CountOnlySeedWork) -> bool {
    !plan
        .modules
        .iter()
        .any(|module| module.object == seed.object)
        && plan.modules_skipped.iter().any(|skipped| {
            skipped.subject == seed.object_path
                && plan::is_closure_awaiting_publication(&skipped.reason)
        })
}

/// One queued record envelope: move-only, so each record crosses dispatch
/// through exactly one owned envelope. The payload (`DiscoveryRecord`, a
/// frozen `Copy` ABI type) is still read by value for field checks, but a
/// by-value read never creates a second dispatchable owner: only this
/// envelope (or the terminal batch/error prefix it moves into) carries the
/// record to dispatch or retention.
#[derive(Clone)]
struct QueuedDiscoveryRecord {
    record: DiscoveryRecord,
    terminal_owner: Option<LoaderContextId>,
    terminal_exports: Vec<DynamicExportIdentity>,
}

/// Restore `front` at the head of `queue` in its original order with
/// one bulk move instead of one front insertion per record (each
/// insertion memmoves the whole queue).
fn prepend_queued_records(
    queue: &mut Vec<QueuedDiscoveryRecord>,
    mut front: Vec<QueuedDiscoveryRecord>,
) {
    if front.is_empty() {
        return;
    }
    front.append(queue);
    *queue = front;
}

#[derive(Clone)]
pub(crate) struct TerminalAuthority {
    pub(crate) owner: LoaderContextId,
    pub(crate) exports: Vec<DynamicExportIdentity>,
}

/// The only transfer that may carry a tombstoned loader's final exports.  It
/// stays separate from ordinary pending records so a later generic drain
/// cannot accidentally consume it. Move-only: the batch owns its records,
/// and journal/pause handoffs transfer that ownership instead of copying
/// it. (`TerminalAuthority` keeps its `Clone`: it carries only the owner
/// id and export identities, never records.)
pub(crate) struct TerminalBatch {
    pub(crate) authority: TerminalAuthority,
    records: Vec<QueuedDiscoveryRecord>,
    complete: bool,
    /// The ordinary dispatcher used to keep these accumulators on its stack.
    /// A bounded Finish keeps them with the SAME batch until its last original
    /// has run: a later EXEC can still explain an earlier loader mismatch.
    dispatch: Option<TerminalDispatch>,
}

#[derive(Default)]
struct TerminalDispatch {
    exec_refresh_views: BTreeSet<ProcessViewId>,
    deferred_mismatches: Vec<ProcessViewId>,
}

impl TerminalBatch {
    pub(crate) fn empty(authority: TerminalAuthority) -> Self {
        Self {
            authority,
            records: Vec::new(),
            complete: false,
            dispatch: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn extend(&mut self, records: impl IntoIterator<Item = DiscoveryRecord>) {
        let start = self.records.len();
        self.records
            .extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }));
        self.authority.tag_matching(&mut self.records[start..]);
    }

    #[cfg(test)]
    pub(crate) fn record_count(&self) -> usize {
        self.records.len()
    }

    #[cfg(test)]
    pub(crate) fn complete(&self) -> bool {
        self.complete
    }

    #[cfg(test)]
    /// Timing brackets of the batch records, in order, for handoff
    /// tests that cannot name the private record vector.
    #[cfg(test)]
    pub(crate) fn record_hook_stamps_for_test(&self) -> Vec<u64> {
        self.records
            .iter()
            .map(|queued| queued.record.hook_ts_ns)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn tagged_owners(&self) -> Vec<Option<LoaderContextId>> {
        self.records
            .iter()
            .map(|queued| queued.terminal_owner)
            .collect()
    }
}

#[derive(Clone, Copy)]
struct TerminalJournal {
    owner: LoaderContextId,
    dispatch_started: bool,
    retry_used: bool,
}

/// One pre-release attachment, activated by the owned executable's post-exec
/// identity check. Clean, ordered lifecycle transport identifies its first
/// EXEC; PID/executable identity alone never authorizes skipping a refresh.
#[derive(Clone, Copy)]
struct OwnedInitialExec {
    view: ProcessViewId,
    context: LoaderContextId,
    revalidated: bool,
}

impl TerminalAuthority {
    fn tag_matching(&self, records: &mut [QueuedDiscoveryRecord]) -> bool {
        let mut matched = false;
        for queued in records {
            let loader_matches = queued.record.kind == DISCOVERY_KIND_LOADER
                && LoaderContextId::from_case_id(queued.record.case_id) == self.owner;
            let selection_matches = queued.record.kind == DISCOVERY_KIND_INTERFACE_RETURN
                && self.exports.iter().any(|export| {
                    export.abi == HookAbi::Interface && export.cookie == queued.record.binding_id
                });
            if loader_matches || selection_matches {
                queued.terminal_owner = Some(self.owner);
                queued.terminal_exports = self.exports.clone();
                matched = true;
            }
        }
        matched
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ModuleTiming {
    first_causal_ns: Option<u64>,
    attach_complete_ns: Option<u64>,
    lost: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CausalTimings {
    modules: BTreeMap<PinnedTimingKey, ModuleTiming>,
    invalidated: bool,
}

impl CausalTimings {
    fn clear(timing: &mut ModuleTiming) {
        timing.lost = true;
        timing.first_causal_ns = None;
        timing.attach_complete_ns = None;
    }

    fn observe(&mut self, module: &PinnedTimingKey, timestamp_ns: u64) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated || timing.lost {
            Self::clear(timing);
            return;
        }
        timing.first_causal_ns = Some(
            timing
                .first_causal_ns
                .unwrap_or(timestamp_ns)
                .min(timestamp_ns),
        );
    }

    fn complete(&mut self, module: &PinnedTimingKey, timestamp_ns: u64) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated
            || timing.lost
            || timing
                .first_causal_ns
                .is_none_or(|first| first > timestamp_ns)
        {
            Self::clear(timing);
            return;
        }
        timing.attach_complete_ns = Some(
            timing
                .attach_complete_ns
                .unwrap_or(timestamp_ns)
                .max(timestamp_ns),
        );
    }

    fn lose(&mut self, module: &PinnedTimingKey) {
        Self::clear(self.modules.entry(module.clone()).or_default());
    }

    fn invalidate(&mut self) {
        self.invalidated = true;
        self.modules.values_mut().for_each(Self::clear);
    }

    /// The capture-level gap: the maximum of the defined per-module gaps and
    /// `null` when none is defined (design §5.5). Subtraction is checked and a
    /// lost or invalidated module never contributes an invented zero.
    fn max_gap_ms(&self) -> Option<u64> {
        if self.invalidated {
            return None;
        }
        self.modules
            .values()
            .filter(|timing| !timing.lost)
            .filter_map(|timing| {
                timing
                    .attach_complete_ns?
                    .checked_sub(timing.first_causal_ns?)
            })
            .max()
            .map(|ns| ns / 1_000_000)
    }

    #[cfg(test)]
    fn gap_ns(&self, module: &PinnedTimingKey) -> Option<u64> {
        let timing = self.modules.get(module)?;
        (!timing.lost)
            .then_some((timing.first_causal_ns?, timing.attach_complete_ns?))
            .and_then(|(first, last)| last.checked_sub(first))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestFallback {
    manifest: u32,
    object: u32,
    reason: ManifestStaleReason,
    replacement: PinnedObjectId,
    proof: BoundFallbackProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingManifestFallback {
    manifest: u32,
    object: u32,
    reason: ManifestStaleReason,
    candidate: CandidateFallbackProof,
}

/// Private raw scan instance that can be resolved only against the final
/// reconciled module set. It deliberately includes a process view and pathname:
/// a raw map key alone cannot select a peer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ScanOutcomeLocator {
    view: ProcessViewId,
    key: ObjectKey,
    path: String,
}

impl ScanOutcomeLocator {
    fn module(module: &ScannedModule) -> Self {
        Self {
            view: module.view,
            key: module.key,
            path: module.path.clone(),
        }
    }
}

/// Private raw manifest instance captured from the opened manifest pin before
/// recorded provenance is retargeted. It is never a public key/path relation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ManifestOutcomeLocator {
    key: ObjectKey,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OutcomeOwner {
    Scan(ScanOutcomeLocator),
    Manifest(ManifestOutcomeLocator),
}

/// One rendered corroboration item. `Vec` preserves the repeatable
/// `--manifest` input order; its owners become final pinned IDs only after every
/// accepted manifest has been absorbed and scans have been reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCorroboration {
    owners: Vec<OutcomeOwner>,
    label: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SurfaceRequirement {
    version: (u8, u8),
    all_names: BTreeMap<String, usize>,
    resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TableClaims {
    all_names: BTreeMap<String, usize>,
    resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateTableProof {
    address: u64,
    requirement: SurfaceRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateFallbackProof {
    module_view: ProcessViewId,
    module_key: ObjectKey,
    module_path: String,
    recorded_key: ObjectKey,
    object_path: String,
    provenance_path: String,
    is_module: bool,
    replacement: PinnedObjectId,
    tables: Vec<CandidateTableProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RequiredTarget {
    object: PinnedObjectId,
    file_offset: u64,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundTableProof {
    address: u64,
    version: (u8, u8),
    entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundFallbackProof {
    module: PinnedObjectId,
    tables: Vec<BoundTableProof>,
    required_targets: BTreeMap<RequiredTarget, usize>,
}

/// How many processes of a `--cgroup` discovery scans.
///
/// ponytail: the capture byte budget already bounds work; this flat cap also bounds
/// `/proc` inventory overhead for cgroups containing thousands of processes.
/// Shared with `inspect --system` as the default `--max-scan-pids`.
/// 1024 by the 2026-11-12 guard round: the raised cap stays
/// now that the fd wall is fixed at the cause (startup rlimit raise plus a
/// fixed reserve, so file learning stays available at 1k identity). The
/// 512 choice is superseded; 2048 still needs a clean TTC re-measure
/// on the reference host (one 8.66 s sample over the +3 s gate on the
/// old binary) and stays
/// behind `--max-scan-pids`. The unmatched-leader-exit event buffer
/// shares this bound (kept at 1024 with the raise).
pub(crate) const MAX_SCAN_PIDS: usize = 1024;

/// Minimum gap between owned-tree watch runs, in nanoseconds: the
/// watch enumerates and scans at most this often, so a fork burst in
/// the owned tree is noticed within milliseconds without scanning on
/// every tick. 10 ms notices tens-of-ms workers early in their lives
/// while bounding watch scans to two per 10 ms.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_SCAN_MIN_NS: u64 = 10_000_000;

/// How many unproven members the owned-tree watch tracks at once:
/// overflow members stay for the ordinary frame path (no fast-path
/// scan, honest gaps as today), so a fork bomb cannot grow watch
/// state without bound.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_UNPROVEN_CAP: usize = 64;

/// How long the owned-tree watch rescans an unproven member, in
/// nanoseconds: slow starters (a worker that dlopens seconds after
/// birth) stay in rotation this long, then drop so a stable tree of
/// never-mapping members costs no steady-state scans. Members that
/// prove a provider leave at once, however young.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RESCAN_HORIZON_NS: u64 = 5_000_000_000;

/// Per-run wall-time budget for the owned-tree watch, in nanoseconds:
/// a run stops scanning further members once it has spent this long,
/// so mapping-heavy members cannot starve the frame's own discovery
/// behind megabytes of rescans. At least one eligible member scans
/// per run (progress); the rest wait for the next run. The per-member
/// backoff carries the steady-state bound (a 345 KB-maps shape drops
/// from 9.3 s to ~3 s of scan stage on backoff alone); this cap is the
/// backstop for pathological single scans, so it sits a hundredfold
/// above typical small-member scans (~1 ms) rather than inside loaded
/// test timing.
pub(crate) const OWNED_WATCH_RUN_BUDGET_NS: u64 = 100_000_000;

/// Attempted-I/O bytes below which one watch scan counts as cheap: an
/// unproductive cheap member keeps the 10 ms watch cadence instead of
/// backing off, so a small interpreted worker that loads its provider
/// a few hundred milliseconds after birth is still proven in time.
/// Only mapping-heavy members (their scans read more) back off.
/// Measured (charged attempted I/O per scan, local 7.0 host): a `sleep`
/// member 20 KB, a python worker with ssl/json/ctypes/hashlib/socket/
/// sqlite3 loaded 21 KB (6 KB of maps); the scan reads mostly the maps
/// text, so the 345 KB-maps shape the backoff exists for costs at
/// least 345 KB. The bound sits well above small interpreters and
/// below that shape.
pub(crate) const OWNED_WATCH_CHEAP_SCAN_BYTES: u64 = 128 * 1024;

/// Per-run attempted-I/O budget for the owned-tree watch, in bytes:
/// the same stop condition in I/O terms, for cache-hot scans whose
/// wall time understates their cost.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RUN_IO_CAP_BYTES: u64 = 2_097_152;

/// How many prompt rescans an owned run member's view gets after an
/// incomplete scan (a member mapping its provider while the scan read its
/// maps). Each retry is the next expedited frame's rescan, so a
/// short-lived worker still attaches inside its life; past the bound the
/// view keeps its partial result and the scan's own gaps, as before.
pub(crate) const OWNED_INCOMPLETE_SCAN_RETRIES: u32 = 3;

/// How a marked newcomer generation's descendant gap was counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NewcomerGapCount {
    /// Its drained exit counted it (or matched an exit that did).
    Exit,
    /// The end-of-run sweep counted it while it was still pending.
    Finish,
}

/// What the discovery pass learned besides the plan itself — everything
/// `discovery_evidence` needs that the plan does not already carry.
#[derive(Debug, Clone, Default)]
struct DiscoveryCounters {
    /// Manifest modules the scan contradicted; the union is attached (spec §4.12).
    conflicts: u64,
    /// Manifest modules nothing corroborated by the time the plan was built.
    uncorroborated: u64,
    /// `Some("ptrace")` when the memory scan could not read a target's memory.
    scan_unavailable: Option<&'static str>,
    scan_ms: u64,
    /// Manifest objects ignored, and why — evidence, never silence.
    notes: Vec<String>,
    /// Objects discovery saw but could not use at all: a mapping with no usable
    /// pathname, exports it could not read, one over the byte caps, a snapshot
    /// that ended early. Whole modules, not entries — the module they belong to
    /// publishes no table, so nothing else in the plan records the loss.
    object_skips: Vec<Skipped>,
    /// The typed cause of every pin wait this scan filed, in scan order
    /// (N1): the defer-whole tail names these instead of guessing from
    /// the fd-exhaustion text. One entry per [`PIN_WAIT_SUBJECT`]
    /// gap the pin loop filed; waits are never excused as
    /// ending-refusals, so the two stay aligned.
    ///
    /// [`PIN_WAIT_SUBJECT`]: crate::discovery::identity::PIN_WAIT_SUBJECT
    pin_wait_causes: Vec<WaitCause>,
    /// Which §4.12 outcome each corroborated module got, so `discovery[]` can
    /// tell an agreement from a conflict instead of publishing a counter with
    /// nothing to explain it.
    corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    /// Stale manifest objects replaced only by exact scan-opened objects.
    manifest_fallbacks: Vec<ManifestFallback>,
    /// Task 3.2 (S1): per-class stderr-noise accumulator. Buffered during the
    /// scan, reported once as summaries, then cleared so live accumulation
    /// starts fresh.
    noise: DiscoveryNoiseAggregator,
    /// Skips this scan dropped because its group was already ending at
    /// scan start. Nonzero means the scan saw less than a live scan would
    /// have, so it cannot settle work owed from before the group ended.
    ending_suppressed_skips: u64,
}

impl DiscoveryCounters {
    /// The notes, on stderr. Called as soon as they are complete rather than from
    /// `report`, because every bail between the two would otherwise swallow them —
    /// and a note is most useful exactly when discovery is about to fail. The same
    /// facts reach the report as `evidence.discovery[].corroboration`.
    fn report_notes(&self) {
        for note in &self.notes {
            eprintln!("p11scope: {note}");
        }
    }

    /// What discovery ended up with, on stderr, before the capture starts.
    /// The unreadable-scan warning always prints; the statistics line is
    /// diagnostics, behind verbose text or the opt-in switch.
    fn report(&self, plan: &plan::AttachPlan) {
        if let Some(reason) = self.scan_unavailable {
            eprintln!(
                "p11scope: the memory scan could not read the target ({reason}); any \
                 --manifest offsets are attached uncorroborated"
            );
        }
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: discovery: {} module(s), {} attach slot(s), scan {}ms, \
                 conflicts {}, uncorroborated {}",
                plan.modules.len(),
                plan.slots.len(),
                self.scan_ms,
                self.conflicts,
                self.uncorroborated,
            );
        }
    }
}

/// Which of spec §4.12's outcomes one `--manifest` gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Corroboration {
    /// Not mapped in scope, or the scan could not run: its offsets stand alone.
    Uncorroborated,
    /// Mapped, and the scan found exactly the same {object, offset} set.
    Agreed,
    /// Mapped, but the two sets differ: attach the union and count a conflict.
    Conflict,
    /// Mapped and identity-matched, but the scan decoded no table in it at all —
    /// the documented primary use of `--manifest` (offsets for a provider the
    /// scan cannot read), not two sources contradicting each other. Attached
    /// exactly like `Conflict`, reported as uncorroborated rather than as a
    /// disagreement: there is no rival set to disagree with.
    ScanEmpty,
    /// Mapped with bytes the manifest did not record: ignore this manifest.
    IdentityMismatch,
}

/// Pure so all four cases are testable without a live target. `identity` is `None`
/// when the object is not mapped in scope (or was not pinnable), `Some(false)` when
/// the object is mapped but its SHA-256 is not the one the manifest recorded.
fn corroborate(
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: bool,
    scan_empty: bool,
) -> Corroboration {
    match identity {
        // A scan that could not read memory found no tables to compare against;
        // that is not evidence against the manifest.
        _ if scan_unavailable => Corroboration::Uncorroborated,
        None => Corroboration::Uncorroborated,
        Some(false) => Corroboration::IdentityMismatch,
        Some(true) if targets_agree => Corroboration::Agreed,
        // Nothing decoded is not a contradiction: the manifest is the only
        // source that ever had offsets here.
        Some(true) if scan_empty => Corroboration::ScanEmpty,
        Some(true) => Corroboration::Conflict,
    }
}

/// [`corroborate`] for one manifest. A getter-only manifest claims no
/// table, only where its getters are (`targets_agree` then asks whether a
/// decoded table holds one of them there), so a scan that decoded other
/// targets is not a contradiction: it stays uncorroborated until a table
/// holds a getter. The identity comparison is unchanged.
fn corroborate_manifest(
    getter_only: bool,
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: impl FnOnce(bool) -> bool,
    scan_empty: bool,
) -> Corroboration {
    let agree = targets_agree(getter_only);
    match corroborate(scan_unavailable, identity, agree, scan_empty) {
        Corroboration::Conflict | Corroboration::ScanEmpty if getter_only => {
            Corroboration::Uncorroborated
        }
        outcome => outcome,
    }
}

struct ScanView<'a> {
    modules: Vec<&'a ScannedModule>,
    agrees: bool,
}

/// The scan views of the exact opened object a manifest describes. A digest is a
/// comparison conjunct, never authority to choose among byte-identical ordinary
/// files. Every process view of the same exact object is retained for target union.
fn scan_view<'a>(
    m: &Manifest,
    modules: &'a [ScannedModule],
    scan_pins: &PinnedObjects,
    manifest_pins: &PinnedObjects,
) -> Option<ScanView<'a>> {
    let sha = m
        .objects
        .iter()
        .find(|object| object.path == m.module_path)
        .and_then(|object| object.identity.sha256.as_deref());
    let own = manifest_pins.id_for_path(&m.module_path);
    let exact: Vec<&ScannedModule> = modules
        .iter()
        .filter(|module| {
            let Some(scan) = scan_pins.id_for_scanned(module, module.key, &module.path) else {
                return false;
            };
            let Some(own) = own else { return false };
            scan_pins.exactly_matches(scan, manifest_pins, own)
                && scan_pins.summary(scan).map(|pin| pin.sha256) == sha
        })
        .collect();
    if !exact.is_empty() {
        return Some(ScanView {
            modules: exact,
            agrees: true,
        });
    }
    let path_matches: Vec<&ScannedModule> = modules
        .iter()
        .filter(|module| {
            module.path == m.module_path
                && scan_pins
                    .id_for_scanned(module, module.key, &module.path)
                    .is_some()
        })
        .collect();
    // A module the scan saw but could not pin has no hash to disagree with: that is
    // "nothing corroborated it", never "the manifest is wrong".
    (!path_matches.is_empty()).then_some(ScanView {
        modules: path_matches,
        agrees: false,
    })
}

/// Capture-local opened object and file offset for every entry the scan decoded.
#[cfg(test)]
fn scanned_targets(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    scanned_targets_without(modules, pinned, &BTreeSet::new())
}

fn scanned_targets_without(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
    ignored: &BTreeSet<PinnedObjectId>,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    modules
        .iter()
        .flat_map(|module| {
            module.tables.iter().flat_map(move |table| {
                table.entries.iter().map(move |entry| {
                    let id = pinned.id_for_scanned(module, entry.object, &entry.object_path)?;
                    Some((!ignored.contains(&id)).then_some((id, entry.file_offset)))
                })
            })
        })
        .collect::<Option<Vec<_>>>()
        .map(|targets| targets.into_iter().flatten().collect())
}

/// The same set resolved through the manifest's exact opened pins in this capture.
fn manifest_targets(
    m: &Manifest,
    pinned: &PinnedObjects,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    manifest_target_resolutions(m)
        .into_iter()
        .filter_map(|resolution| match *resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                let record = m.objects.iter().find(|o| o.id == object)?;
                Some((record, file_offset))
            }
            _ => None,
        })
        .map(|(record, file_offset)| Some((pinned.id_for_path(&record.path)?, file_offset)))
        .collect()
}

/// Replaces every `{device, inode}` a manifest *recorded* with the identity of the
/// object this capture actually *pinned* for it: the scan's pin of the module it
/// corroborated when there is one, this manifest's own pin otherwise.
///
/// A recorded pair is an identity from another host, another mount or another boot —
/// it is not an identity in this capture's namespace, and it must never be used as
/// one. Two things break if it is:
///
///  - plan lowering resolves a recorded pair to a capture-local pin, so a pair that
///    happens to equal an *unrelated* live pin (inode reuse after a rebuild is enough)
///    would select that file's ID;
///  - the union of §4.12 lands in two slots on one address, double-counting every
///    call, whenever the scan and the manifest name one object differently.
///
/// After this pass every manifest key lowers to the intended capture-local pin ID;
/// `attach.rs` resolves only that ID, with no key or path fallback.
pub(crate) fn retarget_to_pins(
    m: &mut Manifest,
    scanned: &[&ScannedModule],
    scan_pins: &PinnedObjects,
    own_pins: &PinnedObjects,
) {
    // Only exact opened objects named by the matched scan views. Digest equality
    // cannot choose among two ordinary byte-identical files.
    let seen: BTreeSet<PinnedObjectId> = scanned
        .iter()
        .flat_map(|module| {
            std::iter::once((module.key, module.path.as_str()))
                .chain(
                    module
                        .tables
                        .iter()
                        .flat_map(|table| &table.entries)
                        .map(|entry| (entry.object, entry.object_path.as_str())),
                )
                .filter_map(|(key, path)| scan_pins.id_for_scanned(module, key, path))
        })
        .collect();
    // Driven from `objects[]`, because that is what was pinned: `pin_manifest_objects`
    // opens `ObjectRecord.path` and files the pin under it, so the own-pin lookup below
    // is an exact match rather than a second guess at which record describes which
    // file. `plan::provenance_of` then says which provenance record the plan will read
    // that object's identity from — the same relation, so the record rewritten here is
    // always the record read there.
    let updates: Vec<(usize, ObjectKey)> = m
        .objects
        .iter()
        .filter_map(|object| {
            let own = own_pins.id_for_path(&object.path)?;
            let summary = seen
                .iter()
                .copied()
                .find(|scan| scan_pins.exactly_matches(*scan, own_pins, own))
                .and_then(|scan| scan_pins.summary(scan))
                .or_else(|| own_pins.summary(own))?;
            Some((plan::provenance_of(m, object)?, summary.key))
        })
        .collect();
    for (index, key) in updates {
        let provenance = &mut m.provenance_objects[index];
        provenance.device_major = key.device.major;
        provenance.device_minor = key.device.minor;
        provenance.inode = key.inode;
    }
}

/// Re-derives the §4.12 outcome for every manifest the attach-time
/// reconciliation had to judge blind.
///
/// Corroboration is judged **by capture end**: the design says the observer
/// "corroborates automatically whenever the object is mapped in scope (scan or
/// a live export record)" (spec §4.12), and the schema says `uncorroborated`
/// means "not mapped in scope, or no scan"
/// (`docs/schema/observed-profile-v2.md`). But `rebuild_discovered` — the only
/// caller of `corroborate` — runs once, at attach. A target held on a barrier
/// maps its provider afterwards: the reconciliation sees nothing, records
/// `uncorroborated`, and the live path only ever retains or invalidates that
/// record. By the end the same opened object carries both a scan alias and a
/// manifest alias, and the recorded outcome is stale.
///
/// Only a recorded `uncorroborated` is revisited. Every other outcome was
/// derived with the scan already in hand, and an `identity_mismatch` or
/// `object_fallback` is a decision, not a gap waiting to be filled.
///
/// One re-derived outcome per opened object: the recorded outcome does not
/// carry which manifest produced it. Walking manifests are compared as one
/// union; each getter-only manifest is judged on its own, and the object
/// keeps the weakest reading ([`weakest_corroboration`]).
fn recorroborate_at_capture_end(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    manifests: &[Manifest],
    counters: &DiscoveryCounters,
) -> BTreeMap<PinnedObjectId, Corroboration> {
    let mut derived = BTreeMap::new();
    // A scan that could not read memory found no tables to compare against;
    // that is not evidence against any manifest, at attach or at the end.
    if counters.scan_unavailable.is_some() {
        return derived;
    }
    for object in counters
        .corroboration
        .iter()
        .filter(|(_, label)| *label == "uncorroborated")
        .flat_map(|(objects, _)| objects)
    {
        // Both a scan alias and a manifest alias resolve to this one opened
        // object: it is mapped in scope, and the scan pinned it.
        if pinned.sources(*object) != ["scan", "manifest"] {
            continue;
        }
        let scanned: Vec<&ScannedModule> = modules
            .iter()
            .filter(|module| module.object == *object)
            .map(|module| &module.scanned)
            .collect();
        let Some(scan_targets) = scanned_targets_without(&scanned, pinned, &BTreeSet::new()) else {
            // An entry with no comparable pinned identity: there is no exact
            // set to compare, so the recorded outcome stands.
            continue;
        };
        let describing: Vec<&Manifest> = manifests
            .iter()
            .filter(|manifest| manifest_module_object(manifest, pinned) == Some(*object))
            .collect();
        let scan_empty = scanned
            .iter()
            .flat_map(|module| &module.tables)
            .all(|table| table.entries.is_empty());
        let (getter_only, walking): (Vec<&Manifest>, Vec<&Manifest>) = describing
            .iter()
            .partition(|manifest| crate::manifest_input::is_getter_only(manifest));
        // Walking manifests keep the exact-set rule over their union. Each
        // getter-only manifest claims only where its own getters are, so it
        // is judged on its own: a table holding a sibling's getter, or a
        // sibling's agreeing walk, never vouches for it, and a table that
        // lacks its getter says nothing against it.
        let mut outcomes = Vec::new();
        if !walking.is_empty() {
            let Some(own_targets) = walking
                .iter()
                .map(|manifest| manifest_targets(manifest, pinned))
                .collect::<Option<Vec<_>>>()
                .map(|sets| sets.into_iter().flatten().collect())
            else {
                continue;
            };
            outcomes.push((false, own_targets));
        }
        // A manifest with no comparable target set leaves the recorded
        // outcome standing for the whole object, as a walk's does.
        let Some(getter_targets) = getter_only
            .iter()
            .map(|manifest| manifest_targets(manifest, pinned))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        outcomes.extend(getter_targets.into_iter().map(|targets| (true, targets)));
        let Some(outcome) = outcomes
            .into_iter()
            .map(|(getter_only, own_targets)| {
                corroborate_manifest(
                    getter_only,
                    false,
                    // Scan and manifest resolved to one opened object, so
                    // the identity comparison already succeeded.
                    Some(true),
                    |getter_only| {
                        if getter_only {
                            pinned.shares_targets(&scan_targets, pinned, &own_targets)
                        } else {
                            pinned.exactly_same_targets(&scan_targets, pinned, &own_targets)
                        }
                    },
                    scan_empty,
                )
            })
            .reduce(weakest_corroboration)
        else {
            continue;
        };
        derived.insert(*object, outcome);
    }
    derived
}

/// The one outcome an object keeps when several manifests describe it: a
/// conflict stands; otherwise the least corroborated reading, so no
/// manifest reads agreed on another's evidence.
fn weakest_corroboration(left: Corroboration, right: Corroboration) -> Corroboration {
    let rank = |outcome| match outcome {
        Corroboration::Conflict => 0,
        Corroboration::IdentityMismatch => 1,
        Corroboration::Uncorroborated => 2,
        Corroboration::ScanEmpty => 3,
        Corroboration::Agreed => 4,
    };
    if rank(left) <= rank(right) {
        left
    } else {
        right
    }
}

fn corroboration_corroborates(outcome: Corroboration) -> bool {
    matches!(outcome, Corroboration::Agreed | Corroboration::Conflict)
}

/// Enumerates the processes in `scope`. Shared with `inspect --system`,
/// which walks the same membership with scan-only semantics.
pub(crate) fn scope_pids(scope: &Scope) -> (Vec<u32>, Vec<Skipped>) {
    // Whole-machine scope: every numeric /proc entry is a thread-group ID
    // (threads live under /proc/<pid>/task, never top-level). No cgroup path
    // is consulted; the caller's scan cap still bounds discovery.
    if matches!(scope, Scope::System) {
        let mut pids = Vec::new();
        let mut lost = Vec::new();
        match std::fs::read_dir("/proc") {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(error) => {
                            lost.push(Skipped {
                                subject: scope_label(scope),
                                reason: format!(
                                    "a /proc entry could not be read ({error}); membership absence is not authoritative"
                                ),
                            });
                            continue;
                        }
                    };
                    if let Some(pid) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse::<u32>().ok())
                    {
                        pids.push(pid);
                    }
                }
            }
            Err(error) => lost.push(Skipped {
                subject: scope_label(scope),
                reason: format!("/proc could not be listed ({error}); no process was discovered"),
            }),
        }
        pids.sort_unstable();
        pids.dedup();
        return (pids, lost);
    }
    let (path, io_root) = match scope {
        Scope::Pid(pid) => return (vec![*pid], Vec::new()),
        Scope::Cgroup { path, dir, .. } => (
            path.as_path(),
            PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())),
        ),
        Scope::System => unreachable!("system scope returns above"),
    };
    let mut pids = Vec::new();
    let mut lost = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let dir = io_root.join(&relative);
        let label_dir = path.join(&relative);
        match std::fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(text) => {
                // A member outside this observer's PID namespace is
                // listed as 0: loud, never a pid to scan. Pid 0 reads
                // as provably dead downstream, so passing it through
                // would silence invisibility into a fake clean walk.
                let mut invisible = 0usize;
                pids.extend(
                    text.lines()
                        .filter_map(|line| match line.trim().parse::<u32>() {
                            Ok(0) => {
                                invisible += 1;
                                None
                            }
                            Ok(pid) => Some(pid),
                            Err(_) => None,
                        }),
                );
                if invisible > 0 {
                    let members = if invisible == 1 {
                        "1 member is".to_string()
                    } else {
                        format!("{invisible} members are")
                    };
                    lost.push(Skipped {
                        subject: label_dir.display().to_string(),
                        reason: format!(
                            "{members} listed as 0 in cgroup.procs: outside this observer's PID \
                             namespace, so none of them was scanned; a provider only they map \
                             is never discovered"
                        ),
                    });
                }
            }
            // Absent is not unreadable: a directory in the tree that is not a
            // cgroup has no `cgroup.procs` and hides nothing. Anything else —
            // permission, I/O — means processes exist here that were never listed.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => lost.push(Skipped {
                subject: label_dir.display().to_string(),
                reason: format!(
                    "cgroup.procs could not be read ({error}); no process of this cgroup \
                     was scanned"
                ),
            }),
        }
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(error) => {
                            lost.push(Skipped {
                                subject: label_dir.display().to_string(),
                                reason: format!(
                                    "a cgroup directory entry could not be read ({error}); membership absence is not authoritative"
                                ),
                            });
                            continue;
                        }
                    };
                    let relative_entry = relative.join(entry.file_name());
                    match entry.file_type() {
                        Ok(kind) if kind.is_dir() => stack.push(relative_entry),
                        Ok(_) => {}
                        Err(error) => lost.push(Skipped {
                            subject: path.join(&relative_entry).display().to_string(),
                            reason: format!(
                                "a cgroup directory entry type could not be read ({error}); membership absence is not authoritative"
                            ),
                        }),
                    }
                }
            }
            // Gone, not hidden — the same rule as above, and the container
            // cgroups this walks churn constantly. A cgroup is only removable
            // once it is empty, so a directory that vanished between its
            // parent's listing and this read held no process to lose.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => lost.push(Skipped {
                subject: label_dir.display().to_string(),
                reason: format!(
                    "the cgroup directory could not be listed ({error}); any process \
                     below it was never discovered"
                ),
            }),
        }
    }
    pids.sort_unstable();
    pids.dedup();
    (pids, lost)
}

/// What a scope-wide loss is filed under: the cgroup path, the pid, or the
/// whole machine.
/// The skip subject naming a scope. Shared with `inspect --system`.
pub(crate) fn scope_label(scope: &Scope) -> String {
    match scope {
        Scope::Pid(pid) => format!("pid {pid}"),
        Scope::Cgroup { path, .. } => path.display().to_string(),
        Scope::System => "system".to_string(),
    }
}

/// Reads, parses and schema-checks one `--manifest`.
pub(crate) fn read_manifest_file(path: &Path) -> Result<Manifest> {
    let text = read_manifest(path)
        .map_err(|error| anyhow!("reading manifest {}: {error}", path.display()))?;
    parse_manifest_text(&text, path)
}

pub(crate) fn parse_manifest_text(text: &str, path: &Path) -> Result<Manifest> {
    let document: serde_json::Value = serde_json::from_str(text)
        .with_context(|| format!("parsing manifest {}", path.display()))?;
    if document.get("schema").and_then(serde_json::Value::as_str) != Some(SCHEMA) {
        bail!(
            "manifest schema mismatch: got {:?}, this build expects {SCHEMA:?}; \
             rerun `p11scope-discover` to rediscover the module",
            document.get("schema")
        );
    }
    let manifest: Manifest = serde_json::from_str(text)
        .with_context(|| format!("parsing manifest {}", path.display()))?;
    Ok(manifest)
}

/// Count the trusted reservation rows: the full trusted-object total
/// across every manifest plus pre-arm paths, with no 512 clamp (several
/// manifests are allowed, so the total can exceed it). Parse-only — no
/// opens, no retained state. Unparseable manifests contribute nothing
/// here; the pin path reports them through its own errors and gaps.
pub(crate) fn count_trusted_reservation_rows(
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
) -> usize {
    let mut total = prearm_modules.len();
    for path in manifests {
        if let Ok(manifest) = read_manifest_file(path) {
            total = total.saturating_add(manifest.objects.len());
        }
    }
    total
}

/// The file identities (`st_dev`, `st_ino`) of every manifest's program
/// object (`module_path`) whose manifest hooks table getters. The scan
/// reads these objects for file-backed function tables, the same search
/// `--module <program>` runs, without narrowing the scan: a process that
/// fetched its table before the capture began is counted through the
/// scanned table, and the getter hooks still cover runtime tables.
/// Unreadable manifests and paths contribute nothing here; the pin path
/// reports them through its own errors.
pub(crate) fn getter_manifest_objects(manifests: &[PathBuf]) -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let mut objects = Vec::new();
    for path in manifests {
        let Ok(manifest) = read_manifest_file(path) else {
            continue;
        };
        if manifest.getters.is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&manifest.module_path) {
            objects.push((meta.dev(), meta.ino()));
        }
    }
    objects.sort_unstable();
    objects.dedup();
    objects
}

/// One newcomer queue age in whole milliseconds: first-observed-ready minus
/// first-seen. Either endpoint missing (a failed clock read, a dropped
/// mark) samples unknown — never an invented zero.
fn newcomer_age_ms(first_seen_ns: Option<u64>, now_ns: Option<u64>) -> Option<u64> {
    let (seen, now) = (first_seen_ns?, now_ns?);
    Some(now.saturating_sub(seen) / 1_000_000)
}

/// Scans one process and pins every object the scan named. The scan's own skips and
/// the pinning skips are printed rather than dropped: a module the observer could
/// see but not read is exactly the gap an operator needs to know about.
/// Test-only convenience: production callers use [`scan_and_pin_with`] so the
/// completeness flag survives (view-collapse fix1c needs it for shape coverage).
#[cfg(test)]
fn scan_and_pin(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
) -> Result<(Vec<ScannedModule>, PinnedObjects)> {
    scan_and_pin_with(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        &mut TeardownDeferralBudget::new(),
        None,
        scan_process_view,
        None,
        Filing::Untracked,
    )
    .map(|(modules, pins, _)| (modules, pins))
}

/// One scan plus its pins plus whether absence inside it is verified. The
/// `complete` flag is the scan-to-live-candidate boundary: only a memory
/// scan that ran unbounded (no stop before, during or after), refused no
/// new candidate, and emitted no truncating skip may retire previously
/// observed modules by absence. Broadening and pinning run after the
/// snapshot, so their own budget effects never rewrite the scan's verdict.
#[allow(clippy::too_many_arguments)]
fn scan_and_pin_with(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
    teardown: &mut TeardownDeferralBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    scan: impl FnOnce(
        &ScanRequest<'_>,
        &ProcessView,
        &mut CaptureWorkBudget,
    ) -> std::result::Result<ScanOutcome, String>,
    reserve: Option<&mut crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)> {
    scan_and_pin_with_proof(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        teardown,
        cancel,
        |request, view, budget| {
            scan(request, view, budget).map(|outcome| (outcome, Vec::new(), BTreeSet::new()))
        },
        reserve,
        filing,
    )
    .map(|(modules, pins, complete, _, _)| (modules, pins, complete))
}

// Test-only: make the next scans on this thread see their view as
// already in its final exit at scan start, and add skips to the next
// scan's outcome as if the scan itself had reported them.
#[cfg(test)]
thread_local! {
    pub(crate) static FORCE_ENDING_AT_SCAN_START: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    pub(crate) static INJECT_SCAN_SKIPS: std::cell::RefCell<Vec<Skipped>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The next scans on this thread fail their mem open as an exit.
    pub(crate) static FORCE_SCAN_MEM_GONE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Pin refusals that come from the target process's own namespace, root
/// or mappings: the parts an exiting process tears down.
const ENDING_PIN_REFUSAL_PREFIXES: [&str; 7] = [
    "cannot identify process mount namespace",
    "process mount namespace changed during discovery",
    "opening object within retained target root",
    "mapping identity unavailable",
    "the target mount table is unreadable",
    "cold member ",
    "cold process ",
];

/// Whether a skip from a scan of a group already ending at scan start is
/// that ending rather than a gap: only a per-process acquisition refusal
/// (a refused memory scan, or a pin refused on the process's namespace,
/// root or mappings). A pin wait is the handle budget's control signal,
/// a capture-wide budget stop is the capture's own limit, and every other
/// skip (an unnormalizable path, a file-level identity refusal) does not
/// depend on the process being alive, so all of those stay.
fn skip_is_ending_refusal(skip: &Skipped) -> bool {
    if skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
        || crate::discovery::scan::names_capture_budget_stop(&skip.reason)
    {
        return false;
    }
    skip.reason.starts_with("memory scan refused: ")
        || skip.reason.contains("(map_files fallback: ")
        || ENDING_PIN_REFUSAL_PREFIXES
            .iter()
            .any(|prefix| skip.reason.starts_with(prefix))
}

/// Generation/exit wordings a memory scan files when its target group
/// exits between two checks of the scan bracket: the `run_while_same`
/// generation errors (`process.rs`) at the initial maps acquisition, the
/// mem-open gate and the final maps re-read, and the original-exit
/// findings of proc-directory acquisition and warm filesystem
/// identification (`process.rs`, `view_filesystem.rs`). Each reaches the
/// engine wrapped once in its `memory scan refused` bracket refusal (the
/// mem-open gate double-wraps). Deliberately absent: the reuse crossing
/// (`proc acquisition crossed a process generation change` proves a live
/// new generation holds the pid), mapping changes, empty or malformed
/// snapshots, and every budget stop — none of those is an exit finding,
/// so they stay loud whatever the pin proves.
const MID_SCAN_EXIT_RACE_DETAILS: [&str; 6] = [
    "process generation changed before target access",
    "process generation changed during target access",
    "original process exited before proc acquisition",
    "original process exited during proc acquisition",
    "original process exited while proc identity was read",
    "original process exited while its filesystem was identified",
];

/// Whether a scan skip is a mid-scan exit race: a `memory scan refused`
/// refusal whose detail names the target group's exit between two scan
/// checks. Candidates only — the silence proof decides.
fn skip_is_mid_scan_exit_refusal(skip: &Skipped) -> bool {
    skip.reason.starts_with("memory scan refused: ")
        && MID_SCAN_EXIT_RACE_DETAILS
            .iter()
            .any(|detail| skip.reason.contains(detail))
}

/// Whether the view's original thread group provably exited during its
/// scan: the shared whole-group proof
/// ([`process::whole_group_proven_exited`]), evaluated lazily and once
/// after the scan. A reused pid, an exec, live members, an unresolved
/// member walk, an exhausted proof budget, a transient check failure and
/// an unprovable pin all read false and stay loud. Empty `/proc` maps
/// never prove an exit here: a zombie leader shows empty maps while its
/// members are alive.
fn mid_scan_exit_proven(view: &ProcessView) -> bool {
    process::whole_group_proven_exited(view)
}

/// One shared teardown-deferral budget per window: at most 1 s of
/// teardown waiting in total across every scan sharing the window.
/// Each dispatch entry opens a fresh window through
/// `begin_teardown_pass`. When spent, remaining teardown cases skip the
/// wait and stay loud as before (their whole-group proof runs once,
/// unproven, without waiting). Busy home desktops are the target: N
/// simultaneous teardowns must not stall discovery N x 1 s.
#[derive(Debug, Clone)]
pub(crate) struct TeardownDeferralBudget {
    remaining: std::time::Duration,
}

/// Total teardown waiting one window may spend, across all its scans.
const TEARDOWN_DEFERRAL_BUDGET: std::time::Duration = std::time::Duration::from_millis(1000);

impl TeardownDeferralBudget {
    fn new() -> Self {
        Self {
            remaining: TEARDOWN_DEFERRAL_BUDGET,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_remaining(remaining: std::time::Duration) -> Self {
        Self { remaining }
    }

    fn remaining(&self) -> std::time::Duration {
        self.remaining
    }

    fn consume(&mut self, elapsed: std::time::Duration) {
        self.remaining = self.remaining.saturating_sub(elapsed);
    }
}

impl Default for TeardownDeferralBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {}

/// A teardown in flight: the leader is `PF_EXITING`-not-zombie, so the
/// census is unproven now but will prove once the page teardown lands.
/// Holds the scan's refusals and its mem-`gone` latch across one bounded
/// wait (lightweight exit polling, then the shared whole-group proof
/// once), so a large child killed mid-scan files no loud gap. Returns
/// whether the re-proof proves the exit; live groups never enter (their
/// leader carries no `PF_EXITING`) and stay loud without waiting.
///
/// The wait charges the pass's shared [`TeardownDeferralBudget`] (at most
/// its remaining allowance; exhausted means no wait, loud as before) and
/// breaks early on the operator stop flag or a capture-budget stop.
/// Pidfd pins wait via one timed `wait_ready` (immediate wake); fallback
/// pins keep the stat poll.
fn teardown_wait_and_reprove(
    view: &ProcessView,
    teardown: &mut TeardownDeferralBudget,
    budget: &CaptureWorkBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> bool {
    use std::time::{Duration, Instant};
    // The page-teardown window scales with touched memory (~160 ms at
    // 1 GiB, ~520 ms at 4 GiB on 7.0.0-43): the pass's shared 1 s budget
    // covers ordinary sizes with margin. When spent, skip the wait and run
    // the proof once unproven — loud as before.
    let allowed = teardown.remaining();
    if allowed.is_zero() {
        return process::whole_group_proven_exited(view);
    }
    // A stop already set, or a budget already stopped, before the wait:
    // skip it (the excuse will be false anyway, so the wait would only
    // delay a loud record that is already decided).
    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        || budget.stopped_reason().is_some()
    {
        return process::whole_group_proven_exited(view);
    }
    let start = Instant::now();
    let deadline = start + allowed;
    let pid = view.pid();
    let cancelled = || {
        cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
            || budget.stopped_reason().is_some()
    };
    // Pidfd pins: one timed wait per slice (immediate wake on exit), so no
    // 10 ms sleep-poll churn. Fallback pins (no pidfd): the stat poll.
    if view.retained_pin().pidfd().is_ok() {
        loop {
            if view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled()
            {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_millis(50));
            match view.retained_pin().wait_ready(Some(slice)) {
                Ok(true) => break,
                Ok(false) => continue,
                // A poll error (other than the pidfd itself vanishing, which
                // the exit checks above already cover) ends the wait: run the
                // proof once rather than spinning on a refusing kernel.
                Err(_) => break,
            }
        }
    } else {
        loop {
            if view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled()
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    teardown.consume(start.elapsed());
    process::whole_group_proven_exited(view)
}

/// One scan plus its pins plus its shape proof: the modules, the pins,
/// the completeness verdict, the negative examined-file evidence, and
/// the provider `.so`-set of the scan's own initial maps.
type ScanProofResult = (
    Vec<ScannedModule>,
    PinnedObjects,
    bool,
    Vec<ExaminedObject>,
    BTreeSet<ObjectKey>,
);

/// [`scan_and_pin_with`] plus the scan's own shape proof for
/// view-collapse coverage: the negative examined-file evidence and the
/// provider `.so`-set of the scan's own initial maps. The completeness
/// verdict is computed once, here, identically for both wrappers.
#[allow(clippy::too_many_arguments)]
fn scan_and_pin_with_proof(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
    teardown: &mut TeardownDeferralBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    scan: impl FnOnce(
        &ScanRequest<'_>,
        &ProcessView,
        &mut CaptureWorkBudget,
    ) -> std::result::Result<
        (ScanOutcome, Vec<ExaminedObject>, BTreeSet<ObjectKey>),
        String,
    >,
    mut reserve: Option<&mut crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
) -> Result<ScanProofResult> {
    let mount_parked_before = view.has_parked_mount_table();
    let stop_before = budget.stopped_reason();
    let refusals_before = budget.refusal_counts();
    // A group already in its final exit when its scan starts can run no
    // code during or after the scan, so a refusal or pin skip on it is the
    // process ending, not a provider gone unobserved. A group that was
    // live at scan start keeps every refusal, even if it exits mid-scan.
    let ending_at_start = view.final_exit_in_progress();
    #[cfg(test)]
    let ending_at_start = ending_at_start || FORCE_ENDING_AT_SCAN_START.with(std::cell::Cell::get);
    // The executable a later exit-rescan record names is sampled here,
    // while the group still runs code — never from a group already in
    // its final exit.
    if !ending_at_start && !budget.exit_rescans().is_off() {
        view.sample_exe();
    }
    let scan_start = crate::attach::monotonic_ns();
    let request = ScanRequest {
        pid: view.pid(),
        hints,
        hooks,
    };
    #[cfg(test)]
    let scanned = if FORCE_SCAN_MEM_GONE.with(std::cell::Cell::get) {
        crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
            &request,
            view,
            budget,
            "opening retained proc member: No such file or directory (os error 2)",
        )
        .map(|outcome| (outcome, Vec::new(), BTreeSet::new()))
    } else {
        scan(&request, view, budget)
    };
    #[cfg(not(test))]
    let scanned = scan(&request, view, budget);
    // The scan's first-read stash is taken on every path, the error
    // return included, so it never reaches another view's record.
    let first_read = budget.exit_rescans_mut().take_first_read(view.pid());
    stage.span(
        crate::timing::StageKind::Scan,
        "scan_view",
        scan_start,
        crate::attach::monotonic_ns(),
    );
    #[allow(unused_mut)]
    let (mut outcome, scan_examined, scan_shape) =
        scanned.map_err(|error| anyhow!("scanning process view {:?}: {error}", view.id()))?;
    #[cfg(test)]
    INJECT_SCAN_SKIPS.with(|inject| {
        let injected = std::mem::take(&mut *inject.borrow_mut());
        match &mut outcome {
            ScanOutcome::Scanned { skipped, .. } | ScanOutcome::Unavailable { skipped, .. } => {
                skipped.extend(injected)
            }
        }
    });
    // A leader torn down between the scan-start proof and the scan's
    // own reads (`PF_EXITING`-not-zombie, empty maps, pidfd unready)
    // proves nothing yet but will prove within its page-teardown window:
    // hold its refusals and its mem-`gone` latch across one bounded wait
    // and re-proof, recording only if still unproven. Live groups never
    // enter — their leader carries no `PF_EXITING` — and stay loud
    // without waiting. The census itself is unchanged: a non-zombie
    // leader still proves nothing, the engine only waits for the zombie.
    let mut deferred_proven = false;
    let mut deferral_ran = false;
    if !ending_at_start {
        let has_gone = outcome.unavailable_reason() == Some("gone");
        let has_deferrable_skip = outcome
            .skipped()
            .iter()
            .any(|skip| skip_is_ending_refusal(skip) || skip_is_mid_scan_exit_refusal(skip));
        if (has_gone || has_deferrable_skip) && process::leader_exiting_not_zombie(view) {
            deferral_ran = true;
            let wait_start = crate::attach::monotonic_ns();
            deferred_proven = teardown_wait_and_reprove(view, teardown, budget, cancel);
            stage.span(
                crate::timing::StageKind::Scan,
                "teardown_wait",
                wait_start,
                crate::attach::monotonic_ns(),
            );
        }
    }
    let complete = outcome.unavailable_reason().is_none()
        && stop_before.is_none()
        && budget.stopped_reason().is_none()
        && budget.refusal_counts() == refusals_before
        && !outcome
            .skipped()
            .iter()
            .any(|skip| scan_skip_truncates(&skip.reason));
    // A mem `gone` is a process exiting under its re-scan, not a
    // capture-wide loss: it becomes one held exit-rescan record instead
    // of the latch (see `crate::discovery::exit_rescan`). The record
    // takes the same lazy post-scan proof as the mid-scan exit races
    // (zombie or reaped by now, or the teardown wait just proved it);
    // unproven, it waits for the view's retirement and keeps the
    // capture-wide latch if it never proves. Only a `gone` pays for the
    // proof read; any other unavailable reason latches as before, and so
    // does a `gone` the full ledger refuses.
    let gone = outcome.unavailable_reason() == Some("gone");
    let gone_proven = gone
        && if deferral_ran {
            deferred_proven
        } else {
            process::whole_group_proven_exited(view)
        };
    // Metrics (no exit taps, no call tally): the v0.7.2 rule exactly, a
    // proven `gone` is silent and an unproven one latches; no record.
    let rescans_off = budget.exit_rescans().is_off();
    let gone_silenced = rescans_off && gone_proven;
    let gone_held = gone && !rescans_off && {
        let proven = gone_proven;
        budget.exit_rescans_mut().hold(
            crate::discovery::exit_rescan::ExitRescan::new(
                view.id(),
                view.pid(),
                view.admitted_ns(),
                view.start_time(),
                proven,
                first_read,
            )
            .with_scan_ns(scan_start)
            .with_executable(view.sampled_exe()),
        )
    };
    if !gone_held && !gone_silenced {
        counters.scan_unavailable = counters.scan_unavailable.or(outcome.unavailable_reason());
    }
    // Retain acquisition losses before pinning can fail on an exited
    // generation. Refusals an ending group may excuse are held until the
    // pins are done: a capture-wide stop set during this scan can hide
    // behind their text, so such a scan excuses nothing.
    let mut held = Vec::new();
    // A group that was live at scan start but provably exited by the
    // failed validation takes the silent exited path for its exit races:
    // no record (an exit is not undisclosed loss), but the class still
    // counts in the retry breakdown like every other skip. Evaluated
    // lazily and once: only an exit-shaped refusal pays for the fresh
    // proof read. When the teardown wait already ran, its verdict is
    // reused — the same proof, moments old — instead of a second read.
    let mut mid_scan_exit: Option<bool> = deferral_ran.then_some(deferred_proven);
    let mem_subject = crate::discovery::scan::mem_open_subject(view.pid());
    for skipped in outcome.skipped() {
        // The mem-open record of a held `gone` is replaced by the
        // exit-rescan record: counted like any exit race here. A `gone`
        // the ledger refused keeps its record and its latch.
        if gone_held && skipped.subject == mem_subject {
            counters.noise.note_skip(&skipped.subject, &skipped.reason);
            attribution::note(skipped);
            continue;
        }
        if (ending_at_start || deferred_proven) && skip_is_ending_refusal(skipped) {
            held.push(skipped.clone());
            continue;
        }
        // When the teardown wait ran, `mid_scan_exit` already holds its
        // verdict — the same whole-group proof, moments old — so no
        // second proof read runs here.
        if skip_is_mid_scan_exit_refusal(skipped)
            && *mid_scan_exit.get_or_insert_with(|| mid_scan_exit_proven(view))
        {
            counters.noise.note_skip(&skipped.subject, &skipped.reason);
            attribution::note(skipped);
            continue;
        }
        record_scan_skip(counters, skipped.clone());
    }
    if let ScanOutcome::Scanned { scan_ms, .. } = &outcome {
        counters.scan_ms = counters.scan_ms.saturating_add(*scan_ms);
    }
    let mut modules = match outcome {
        ScanOutcome::Scanned { modules, .. } | ScanOutcome::Unavailable { modules, .. } => modules,
    };
    // Broad (Task 1.6) augments swept modules with validated fixed-family
    // tables before pinning, so pinning covers the union with one call.
    if broad_admit {
        broad_fixed_pool_pass(view, &mut modules, budget, counters);
    }
    let pin_start = crate::attach::monotonic_ns();
    // Fix7 F1: the tick's reserve budgets the pin loop itself, so a scan
    // that wants more pins than the headroom covers stops with the rest
    // pending instead of opening into `EMFILE`. Every site files
    // through the single `acquire()`, so one scan can no longer retain
    // past the cap.
    let mut pin_wait_causes = Vec::new();
    let pinned = pin_scanned_view_objects_with_filing(
        view,
        &modules,
        budget,
        reserve.as_deref(),
        filing,
        &mut pin_wait_causes,
    );
    stage.span(
        crate::timing::StageKind::Pin,
        "pin_view_objects",
        pin_start,
        crate::attach::monotonic_ns(),
    );
    let excuse = (ending_at_start || deferred_proven) && budget.stopped_reason() == stop_before;
    if excuse {
        counters.ending_suppressed_skips += held.len() as u64;
    } else {
        for skipped in held {
            record_scan_skip(counters, skipped);
        }
    }
    let (pinned, pin_skips) =
        pinned.map_err(|error| anyhow!("pinning process view {:?}: {error}", view.id()))?;
    // N1: the typed wait causes ride beside the gaps (waits are never
    // excused below, so the two stay aligned one cause per wait gap).
    counters.pin_wait_causes.extend(pin_wait_causes);
    for skipped in pin_skips {
        if excuse && skip_is_ending_refusal(&skipped) {
            counters.ending_suppressed_skips += 1;
            continue;
        }
        record_scan_skip(counters, skipped);
    }
    // The scan's mount-table park, if newly retained, debits here beside
    // the pins: the slot persists across passes, so the next admission
    // decision must see it the same tick. This covers every return where
    // the view can persist, including waited-whole named views (which
    // retain their parks); the pinning-error return above skips it, but
    // both reserve callers drop the view there, so the park is dropped
    // with it and the next snapshot corrects — conservative like the
    // pidfd debit, which never refunds either.
    if let Some(tick) = reserve.as_mut() {
        tick.note_mount_table_park(mount_parked_before, view.has_parked_mount_table());
    }
    Ok((modules, pinned, complete, scan_examined, scan_shape))
}

/// Records one scan or pin skip as a counted gap of this scan.
fn record_scan_skip(counters: &mut DiscoveryCounters, skipped: Skipped) {
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    attribution::note(&skipped);
    counters.object_skips.push(skipped);
}

/// Task 1.6 experiment: recognized fixed-family pool layout.
///
/// Recognition is name + geometry + per-table decode validation, in that
/// order: an object exporting `p11scope_fixed` whose 53,760 bytes hold 64
/// contiguous 840-byte `{3,2}` tables (the owned fixture's contract in
/// `tests/fixtures/multi-wrapper/provider.c`). Every table validates through
/// the same bracketed exact-table reader as 1.5 heap publication (maps-A
/// membership, one bounded mem read, same-decoder decode, maps-B stability,
/// generation check); a table that fails any of those is refused loudly,
/// never attached. The symbol lookup intentionally accepts BSS: the pool is
/// filled by the provider constructor at load, so file bytes never carry it.
///
/// What broad does NOT do: unknown-layout builds (no symbol, e.g. the
/// stripped fixture) stay publication-driven; the sweep's file-backed tables
/// are never re-read (a pool table the sweep already decoded is skipped as
/// covered after an entry-equality check); names stay unauthorized (pool
/// tables are unlinked heuristic evidence — the 1.3 mislabel guard is
/// untouched). Costs charge through the shared budget like any other read.
const BROAD_POOL_SYMBOL: &str = "p11scope_fixed";
const BROAD_POOL_TABLES: usize = 64;
const BROAD_POOL_TABLE_BYTES: usize = 840;
const BROAD_POOL_BYTES: usize = BROAD_POOL_TABLES * BROAD_POOL_TABLE_BYTES;
const BROAD_POOL_VERSION: (u8, u8) = (3, 2);

fn broad_fixed_pool_pass(
    view: &ProcessView,
    modules: &mut [ScannedModule],
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
) {
    if !view.still_the_same() {
        return;
    }
    let maps = match Engine::read_maps(view, budget) {
        Ok(maps) => maps,
        Err(_) => {
            broad_note(
                counters,
                "broad fixed-family",
                "the process maps could not be re-read; no fixed-family tables were added",
            );
            return;
        }
    };
    let index = match index_maps_or_refuse(&maps, budget) {
        Ok(index) => index,
        Err(_) => {
            broad_note(
                counters,
                "broad fixed-family",
                "the process maps snapshot was refused; no fixed-family tables were added",
            );
            return;
        }
    };
    for module in modules.iter_mut() {
        broad_fixed_pool_module(view, module, &index, budget, counters);
    }
}

fn broad_note(counters: &mut DiscoveryCounters, subject: &str, reason: &str) {
    let skipped = Skipped {
        subject: subject.to_string(),
        reason: reason.to_string(),
    };
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    attribution::note(&skipped);
    counters.object_skips.push(skipped);
}

fn broad_fixed_pool_module(
    view: &ProcessView,
    module: &mut ScannedModule,
    index: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
) {
    let Some(abi) = module.decoder_abi else {
        return;
    };
    let layout = target_layout(abi);
    let relative = match module.path.strip_prefix('/') {
        Some(relative) => relative,
        None => return,
    };
    let rooted = Path::new("/").join(relative);
    let (file, key) = match open_view_rooted_object_cached(
        view,
        &rooted,
        &mut crate::process::MountTableCache::default(),
        budget,
    ) {
        Ok(opened) => opened,
        Err(_) => return,
    };
    if key != module.key {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the object file identity changed under the scan; \
             no fixed-family tables were added",
        );
        return;
    }
    let snapshot = match read_elf_snapshot(&file, budget) {
        Ok(snapshot) => snapshot,
        Err(_) => return,
    };
    let pool_vaddr =
        match snapshot.defined_symbol_virtual_address(BROAD_POOL_SYMBOL, BROAD_POOL_BYTES) {
            Ok(Some(vaddr)) => vaddr,
            // Not a recognized fixed-family build: silence is correct — selected
            // admission already covered whatever the sweep decoded.
            Ok(None) => return,
            Err(reason) => {
                broad_note(
                    counters,
                    &module.path,
                    &format!("broad fixed-family: {reason}"),
                );
                return;
            }
        };
    let bias = match index
        .entries()
        .iter()
        .find(|entry| entry.device == module.key.device && entry.inode == module.key.inode)
        .and_then(|entry| entry.start.checked_sub(entry.file_offset))
    {
        Some(bias) => bias,
        None => {
            broad_note(
                counters,
                &module.path,
                "broad fixed-family: no mapping of the object remains; \
                 no fixed-family tables were added",
            );
            return;
        }
    };
    let Some(pool) = bias.checked_add(pool_vaddr) else {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the pool address overflows; \
             no fixed-family tables were added",
        );
        return;
    };
    let owned = index.containing(pool).is_some_and(|mapping| {
        mapping.device == module.key.device && mapping.inode == module.key.inode
    });
    if !owned {
        broad_note(
            counters,
            &module.path,
            "broad fixed-family: the pool address is not mapped by the object; \
             no fixed-family tables were added",
        );
        return;
    }
    // Table 0 establishes the stride: without it, stepping is blind.
    let mut tallies = BroadTallies::default();
    let mut refused = 0usize;
    let mut first_reason = None;
    let stride = match broad_pool_table(view, module, index, budget, pool, layout, &mut tallies) {
        Ok(stride) => stride,
        Err(reason) => {
            broad_note(
                counters,
                &module.path,
                &format!(
                    "broad fixed-family: pool table 0 refused ({reason}); the pool layout \
                 is unverified, so no fixed-family tables were added"
                ),
            );
            return;
        }
    };
    if stride != BROAD_POOL_TABLE_BYTES {
        broad_note(
            counters,
            &module.path,
            &format!(
                "broad fixed-family: pool table 0 decoded {stride} bytes, not the \
             {BROAD_POOL_TABLE_BYTES}-byte recipe; no fixed-family tables were added"
            ),
        );
        // Table 0 may already have been added above; drop it — a pool whose
        // stride is unverified contributes nothing. The probe decoded
        // something the sweep did not verify, so the sweep's finished
        // verdict must not survive either.
        module.tables_scan_finished = false;
        module.tables.retain(|table| table.address != pool);
        return;
    }
    let mut refused_ordinals = Vec::new();
    for ordinal in 1..BROAD_POOL_TABLES {
        let offset = (ordinal as u64).saturating_mul(stride as u64);
        let Some(address) = pool.checked_add(offset) else {
            refused += 1;
            refused_ordinals.push(ordinal);
            if first_reason.is_none() {
                first_reason = Some("the pool address overflows".to_string());
            }
            continue;
        };
        if let Err(reason) =
            broad_pool_table(view, module, index, budget, address, layout, &mut tallies)
        {
            refused += 1;
            refused_ordinals.push(ordinal);
            if first_reason.is_none() {
                first_reason = Some(reason);
            }
        }
    }
    let first_reason = first_reason.unwrap_or_else(|| "unknown".to_string());
    if crate::cli::text_is_verbose() {
        eprintln!(
            "p11scope: discovery: broad fixed-family: {}: {} table(s) added, {} \
             already covered, {refused} refused at {refused_ordinals:?} \
             (first reason: {first_reason})",
            module.path, tallies.added, tallies.covered,
        );
    }
    if refused > 0 {
        counters.notes.push(format!(
            "broad fixed-family: {} refused {refused} pool table(s) at {refused_ordinals:?}; \
             first reason: {first_reason}",
            module.path,
        ));
    }
    // Pool augmentation breaks the sweep's finished-ness: added tables mean
    // the sweep alone did not see the whole surface, and refused pool tables
    // mean the union is incomplete. Covered-only pools (added and refused
    // both zero) keep the sweep's verdict.
    if tallies.added > 0 || refused > 0 {
        module.tables_scan_finished = false;
    }
}

#[derive(Default)]
struct BroadTallies {
    covered: usize,
    added: usize,
}

/// Validates one pool table through the shared bracketed reader and appends
/// it unless the sweep already decoded the same bytes. Returns the decoded
/// table size (the pool stride) on success.
fn broad_pool_table(
    view: &ProcessView,
    module: &mut ScannedModule,
    index: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    address: u64,
    layout: LinuxLayout,
    tallies: &mut BroadTallies,
) -> std::result::Result<usize, String> {
    let (_, mut table, bytes) = Engine::read_exact_table_bracketed(
        view, address, layout, index, budget, true,
    )
    .map_err(|refusal| match refusal {
        ExactReadRefusal::Budget => "a decode budget ceiling stopped the validation".to_string(),
        ExactReadRefusal::Unstable => {
            "the mappings moved or the generation changed during validation".to_string()
        }
        ExactReadRefusal::Unreadable => {
            "the pool address was unreadable when validated".to_string()
        }
        ExactReadRefusal::Undecodable => {
            "the pool bytes did not decode as a function table".to_string()
        }
    })?;
    if table.version != BROAD_POOL_VERSION {
        return Err(format!(
            "pool table version is {:?}, not the {:?} recipe",
            table.version, BROAD_POOL_VERSION
        ));
    }
    table.file_offset = match index.resolve(address) {
        Resolved::File {
            file_offset, inode, ..
        } if inode != 0 => Some(file_offset),
        _ => None,
    };
    // Pool tables carry no publication evidence: unlinked, no live return,
    // no manifest support — heuristic evidence with unauthorized names.
    table.live_return = false;
    table.manifest_supported = false;
    if let Some(offset) = table.file_offset
        && let Some(known) = module
            .tables
            .iter()
            .find(|known| known.file_offset == Some(offset) && known.version == table.version)
    {
        if known.entries == table.entries {
            tallies.covered += 1;
            return Ok(bytes.len());
        }
        // Same version-word location, different entries: memory is the
        // live truth, so the pool instance admits alongside — loudly.
        eprintln!(
            "p11scope: discovery: broad fixed-family: {}: pool table at file offset \
                 {offset:#x} diverges from the swept instance; admitting the live bytes",
            module.path,
        );
    }
    module.tables.push(table);
    tallies.added += 1;
    Ok(bytes.len())
}

/// Phase 2 of the two-phase scan: choose which swept pids earn a deep scan.
/// Under the cap this is the identity (all pids ascending — today's exact
/// order); over the cap each provider group sends its lowest pid, rarest
/// providers first, and pids with no provider mapping trail as individuals.
/// Phase-2 selection, shared with `inspect --system` so one implementation
/// decides which swept pids earn a deep scan.
pub(crate) fn select_deep_scan_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        let mut pids: Vec<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        return pids;
    }
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    // File-level rarity: over the whole sweep, how many pids map each file.
    // Each group member maps the group's whole key set, so every member adds
    // one to each of its keys.
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    ordered
        .into_iter()
        .map(|(_, members)| members[0])
        .chain(unmapped)
        .take(max_pids)
        .collect()
}

/// One pid's exact provider `.so`-set: the shape key selection groups
/// by and shape coverage matches against. Shared by the sweep-time
/// grouping above and the scan-time examination check below, so both
/// speak the same key space (never decoded provider modules alone).
fn shape_key(entries: &[MapEntry]) -> BTreeSet<ObjectKey> {
    entries
        .iter()
        .filter(|entry| is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect()
}

/// View-collapse fix1c, hardened by fix4: counts unselected eligible
/// pids whose exact `.so`-set matches a shape a retained deep scan
/// actually examined — the collapsed processes file discovery still
/// covers through one view per shape. `examined` carries the credited
/// shapes of complete retained scans only (each scan's own validated
/// maps plus per-member examination proof, never the advisory phase-1
/// sweep's and never a caller-side pre-read): a representative whose
/// maps changed between sweep and scan, whose scan was incomplete, or
/// whose scan left any shape member unproved contributes nothing, and
/// its old sweep shape stays in the remainder. Empty keys (unmapped
/// individuals, unavailable snapshots) never count: each needs its own
/// slot. Kernel-thread exclusions never count either. Key comparison is
/// sound here because every credited shape carries key-global proof for
/// every member (see [`credited_scan_shape`]); unproved shapes never
/// enter `examined`. Pure over the sweep plus the caller-supplied
/// examined set, so the twins pin it without `/proc`.
pub(crate) fn deep_scan_shape_covered(
    sweep: &[(u32, Vec<MapEntry>)],
    retained: &[u32],
    excluded: &BTreeSet<u32>,
    examined: &BTreeSet<BTreeSet<ObjectKey>>,
) -> usize {
    let retained_set: BTreeSet<u32> = retained.iter().copied().collect();
    sweep
        .iter()
        .filter(|(pid, _)| !retained_set.contains(pid) && !excluded.contains(pid))
        .filter(|(_, entries)| {
            let key = shape_key(entries);
            !key.is_empty() && examined.contains(&key)
        })
        .count()
}

/// View-collapse fix4, hardened by fix5 F1: the shape one retained deep
/// scan may cover — `Some` only when the scan was complete and proved
/// every member of its own shape examined. `own_shape` is the provider
/// `.so`-set of the scan's own initial maps snapshot (never a caller-side
/// pre-read, so a representative that churned between sweep and scan cannot
/// credit its stale old shape). Proof is the union of actual provider
/// observations (`modules`, post-bracket) and negative examined-file
/// evidence (`examined`): a member the scan skipped, narrowed out,
/// excluded, or never opened (notably a data-only `.so` dropped before
/// the scan loop) withholds the whole shape, and the unselected processes
/// sharing it stay counted in the remainder.
///
/// A maps key is not one physical file (Btrfs subvolumes share one maps
/// device while numbering inodes independently), so each member counts
/// as proved only with key-global proof (`key_is_identity`): negative
/// evidence for file A must never credit a process mapping different
/// file B under the same key. Without that proof the whole shape is
/// withheld — per-range `map_files` proof in unselected processes is not
/// wired into this counter, so absence of proof stays in the remainder
/// rather than crediting. Pure over the scan's own result, so the twins
/// pin it without `/proc`.
pub(crate) fn credited_scan_shape(
    complete: bool,
    own_shape: &BTreeSet<ObjectKey>,
    modules: &[ScannedModule],
    examined: &[ExaminedObject],
) -> Option<BTreeSet<ObjectKey>> {
    if !complete || own_shape.is_empty() {
        return None;
    }
    let proved: BTreeSet<ObjectKey> = modules
        .iter()
        .filter(|module| module.key_is_identity)
        .map(|module| module.key)
        .chain(
            examined
                .iter()
                .filter(|object| object.key_is_identity)
                .map(|object| object.key),
        )
        .collect();
    if own_shape.iter().all(|key| proved.contains(key)) {
        Some(own_shape.clone())
    } else {
        None
    }
}

/// True when a scan's pins filed the handle-exhaustion wait gap (fix6
/// A3): at least one library open waits for the next tick, so the view
/// must defer whole instead of admitting partially. Matches the fixed
/// wait subject only; ordinary per-path skips never defer.
fn scan_pins_waited(skips: &[Skipped]) -> bool {
    skips
        .iter()
        .any(|skip| skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT)
}

/// True when a scan's pins waited ONLY for the pre-emptive reserve stop
/// (view-collapse fix7 F1): every wait gap carries the not-attempted
/// detail, so no open ever failed — the guard tripped first. The
/// admission loops file the reserve tail then; any real
/// open-exhaustion wait (fix6 A3) keeps the fd-table-exhausted tail.
/// Ordinary per-path skips are ignored, like in [`scan_pins_waited`].
fn scan_pins_waited_only_for_reserve(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_RESERVE_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}

/// True when a pin result waited for the library-handle budget: at
/// least one pin stopped before the cap. Presence, not exclusivity —
/// a budget wait means the pin set is incomplete however else it
/// skipped, so the caller defers whole rather than applying partial.
/// Live tails and refresh paths restore on this; admission loops keep
/// the tail-selecting `only` variants below.
fn pins_waited_for_handles_budget(skips: &[Skipped]) -> bool {
    skips.iter().any(|skip| {
        skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
            && skip
                .reason
                .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
    })
}

/// True when a scan's pins waited ONLY for the pre-emptive
/// library-handle budget stop (view-collapse fix8 F2): every wait gap
/// carries the not-attempted budget detail, so the cap tripped first
/// and no open ever failed for it. The admission loops file the
/// budget tail then; any real open-exhaustion wait (fix6 A3) keeps
/// the fd-table-exhausted tail. Ordinary per-path skips are ignored,
/// like in [`scan_pins_waited`].
fn scan_pins_waited_only_for_budget(skips: &[Skipped]) -> bool {
    let mut waited = false;
    for skip in skips {
        if skip.subject != crate::discovery::identity::PIN_WAIT_SUBJECT {
            continue;
        }
        if !skip
            .reason
            .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
        {
            return false;
        }
        waited = true;
    }
    waited
}

/// Which defer-whole tail a waited scan files (N1, controller 17:27,
/// I3 scope): unanimous pre-emptive stops keep their tails, any
/// real handle-exhaustion wait keeps the fd tail, and any other
/// waited scan names its typed wait cause instead of guessing
/// fd-exhaustion from the gap text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferWholeTail {
    /// Every wait is a reserve stop: nothing filled, the guard
    /// tripped first.
    Reserve,
    /// Every wait is a library-handle budget stop.
    Budget,
    /// A handle-exhaustion wait (or no typed cause at all): the
    /// legacy fd-table-exhausted tail.
    Handles,
    /// Name this capture-budget cause.
    Cause(WaitCause),
}

/// Selects the defer-whole tail from the typed wait causes a scan
/// recorded, in scan order. Pre-emptive stops break the pin loop,
/// so they sort last; mixed capture-budget waits name the first
/// cause. Empty causes fall back to the legacy text decision at the
/// call site.
fn defer_whole_tail(causes: &[WaitCause]) -> DeferWholeTail {
    if causes.is_empty() {
        return DeferWholeTail::Handles;
    }
    if causes
        .iter()
        .all(|cause| matches!(cause, WaitCause::ReserveStop))
    {
        return DeferWholeTail::Reserve;
    }
    if causes
        .iter()
        .all(|cause| matches!(cause, WaitCause::BudgetStop))
    {
        return DeferWholeTail::Budget;
    }
    if causes
        .iter()
        .any(|cause| matches!(cause, WaitCause::HandleExhaustion))
    {
        return DeferWholeTail::Handles;
    }
    match causes.iter().find(|cause| {
        !matches!(
            cause,
            WaitCause::HandleExhaustion | WaitCause::ReserveStop | WaitCause::BudgetStop
        )
    }) {
        Some(cause) => DeferWholeTail::Cause(*cause),
        // Mixed pre-emptive stops only: the legacy fd text, as today.
        None => DeferWholeTail::Handles,
    }
}

/// The defer-whole head text naming one wait cause. Handle-class
/// causes keep their dedicated tails and never reach here through
/// [`defer_whole_tail`]; their arms stay as the defensive mapping.
fn defer_whole_cause_head(cause: WaitCause) -> &'static str {
    match cause {
        WaitCause::IoCeiling => "capture attempted-I/O ceiling reached while reading a library",
        WaitCause::WorkCeiling => "capture discovery work ceiling reached while scanning a library",
        WaitCause::Deadline => "capture discovery deadline reached while scanning a library",
        WaitCause::ClockUnavailable => "monotonic clock read failed while scanning a library",
        WaitCause::TableWindowCeiling => {
            "discovery window table decode allowance reached while scanning a library"
        }
        WaitCause::InterfaceWindowCeiling => {
            "discovery window interface decode allowance reached while scanning a library"
        }
        WaitCause::HandleExhaustion => "fd table exhausted while opening a library",
        WaitCause::ReserveStop => "capture file-descriptor reserve exhausted",
        WaitCause::BudgetStop => "capture library-handle budget exhausted",
        WaitCause::ParkRefused => "capture resource pool refused the mount-table park",
    }
}

/// The pass-cursor member outcome a waited scan owes (N1): a scan
/// cut short by a capture-budget stop files `CutShortBudgetStop`
/// even though it defers whole. Handle-class waits record nothing
/// (as before), and a scan that ran under an already-stopped
/// budget never got a working turn.
fn waited_member_outcome(
    stop_before: Option<&str>,
    causes: &[WaitCause],
) -> Option<crate::discovery::scan_pass::MemberOutcome> {
    if stop_before.is_some() {
        return None;
    }
    causes
        .iter()
        .any(|cause| cause.is_capture_budget_stop())
        .then_some(crate::discovery::scan_pass::MemberOutcome::CutShortBudgetStop)
}

/// Pids in `sweep` that are kernel threads with no user address space, to
/// be excluded before the deep-scan cap is applied: a successfully-read
/// but empty maps snapshot (never an unavailable one) plus the
/// `PF_KTHREAD` flag in `{proc_root}/<pid>/stat`. Callers count every
/// excluded pid on the pass budget's kernel-thread note and select from
/// the rest, so leftover slots reach user processes instead of threads
/// that can never call a provider. Fail-closed: an unreadable or
/// unparsable stat, a missing flag, a non-empty snapshot, or an
/// unavailable pid all stay eligible. Selection reads a snapshot: a pid
/// recycled between the sweep and the stat read is handled no worse than
/// today's deep-scan classification of a changed generation.
pub(crate) fn kernel_thread_exclusions(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    proc_root: &Path,
) -> BTreeSet<u32> {
    kernel_thread_exclusions_with(sweep, unavailable, &mut |pid| {
        std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"))
    })
}

/// [`kernel_thread_exclusions`] over an injected stat reader: one
/// `read_stat` call per candidate (an empty, available maps snapshot).
pub(crate) fn kernel_thread_exclusions_with(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    read_stat: &mut dyn FnMut(u32) -> std::io::Result<String>,
) -> BTreeSet<u32> {
    let mut excluded = BTreeSet::new();
    for (pid, entries) in sweep {
        if !entries.is_empty() || unavailable.contains(pid) {
            continue;
        }
        let stat = read_stat(*pid);
        let is_kthread = stat.is_ok_and(|text| {
            process::stat_flags_from_stat_text(&text)
                .is_some_and(|flags| flags & process::PF_KTHREAD != 0)
        });
        if is_kthread {
            excluded.insert(*pid);
        }
    }
    excluded
}

/// The user processes among `pids`: everything without the `PF_KTHREAD`
/// flag in `{proc_root}/<pid>/stat`. Kernel threads have no user address
/// space and can never call a provider, so the capture-discovery
/// deep-scan cap counts user processes only (`inspect --system` still
/// triggers over-cap on the unfiltered pid count; see its own path).
/// Fail-closed: an unreadable or unparsable stat keeps the pid.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn user_process_pids(pids: &[u32], proc_root: &Path) -> Vec<u32> {
    pids.iter()
        .copied()
        .filter(|pid| pid_is_user_process(proc_root, *pid))
        .collect()
}

/// One cached pid classification (§8.2): the `/proc/<pid>` directory
/// identity the class was read under, and whether the pid is a user
/// process. The identity is the (inode, mtime) pair from a single
/// `metadata()` call: procfs destroys and recreates the directory on
/// reuse, so a reused pid always gets a fresh inode, while the mtime
/// alone cannot confirm the generation — it is coarse (tick
/// granularity) and set when the inode is created on lookup, not at
/// fork, so two generations can share one. No start time either:
/// stat field 22 has 10 ms (jiffy) resolution, so a same-jiffy reuse
/// carries the same start time — the pair plus always-fresh
/// classification on a miss is the whole guard.
#[derive(Debug, Clone)]
struct PidClassCacheEntry {
    dir_ino: u64,
    dir_mtime: std::time::SystemTime,
    is_user: bool,
}

impl Engine {}

/// True when `pid` is a user process under the same predicate as
/// `user_process_pids`: everything without the `PF_KTHREAD` flag in
/// `{proc_root}/<pid>/stat`. Fail-closed (true) on any unreadable or
/// unparsable stat. Single-pid form so the owned-tree watch can classify
/// lazily and stop once its rotation room fills, instead of reading every
/// unseen pid's stat to admit zero when full.
pub(crate) fn pid_is_user_process(proc_root: &Path, pid: u32) -> bool {
    !std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).is_ok_and(|text| {
        process::stat_flags_from_stat_text(&text)
            .is_some_and(|flags| flags & process::PF_KTHREAD != 0)
    })
}

/// Lazily selects up to `limit` user pids from `pids` in order, calling
/// `is_user` one pid at a time and stopping once `limit` are taken (or
/// `pids` ends). With `limit == 0` calls nothing and returns empty, so a
/// full rotation pays zero stat reads. The owned-tree watch passes
/// `pid_is_user_process`; tests pass a counting closure to prove the bound.
fn select_user_pids_lazily(
    pids: &[u32],
    mut is_user: impl FnMut(u32) -> bool,
    limit: usize,
) -> Vec<u32> {
    let mut out = Vec::new();
    if limit == 0 {
        return out;
    }
    for pid in pids {
        if out.len() >= limit {
            break;
        }
        if is_user(*pid) {
            out.push(*pid);
        }
    }
    out
}

/// Whether an owned-tree watch run has spent its per-run budget and
/// must stop scanning further members: either the `budget_ns`
/// wall-time or the attempted-I/O ceiling stops the run. A failed
/// clock read never stops the run alone (the I/O ceiling still binds
/// it).
fn watch_run_over_budget(
    io_start: u64,
    io_now: u64,
    ns_start: u64,
    ns_now: Option<u64>,
    budget_ns: u64,
) -> bool {
    io_now.saturating_sub(io_start) >= OWNED_WATCH_RUN_IO_CAP_BYTES
        || ns_now.is_some_and(|now| now.saturating_sub(ns_start) >= budget_ns)
}

/// Rescan delay after `unproductive` consecutive unproductive scans
/// of one watched member, in nanoseconds: the first rescan stays
/// prompt (tens-of-ms workers still get caught), then the member
/// backs off to sparse rescans so provider-free mapping-heavy
/// members stop burning every frame. Slow starters stay covered:
/// the delay caps at one second, far inside the rescan horizon.
/// Provisional — ratify by measurement.
fn owned_watch_rescan_delay_ns(unproductive: u32) -> u64 {
    match unproductive {
        0 => 0,
        1 => 10_000_000,
        2 => 25_000_000,
        3 => 50_000_000,
        4 => 100_000_000,
        5 => 250_000_000,
        6 => 500_000_000,
        _ => 1_000_000_000,
    }
}

/// One watched member's executable identity: the `/proc/<pid>/exe`
/// target's (`st_dev`, `st_ino`), or `None` when unreadable. Identity
/// only, compared with itself across scans; never published.
fn owned_watch_member_image(proc_root: &Path, pid: u32) -> Option<(u64, u64)> {
    std::fs::metadata(proc_root.join(pid.to_string()).join("exe"))
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// True when `pid` is provably a kernel thread with no user address
/// space: the `PF_KTHREAD` flag in `{proc_root}/<pid>/stat` plus an
/// empty `{proc_root}/<pid>/maps` (one byte decides; a mapping-heavy
/// address space is never read whole). The single-pid twin of the
/// sweep predicate above, for pids the sweep never snapshotted, so
/// the exit/descendant-gap ledger skips kernel-thread generations at
/// the same cause. Fail-closed: any unreadable or unparsable input —
/// a reaped pid, a refused maps read, a malformed stat — answers
/// false and the caller keeps counting.
pub(crate) fn pid_is_kernel_thread(proc_root: &Path, pid: u32) -> bool {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"));
    let flagged = stat.is_ok_and(|text| {
        process::stat_flags_from_stat_text(&text)
            .is_some_and(|flags| flags & process::PF_KTHREAD != 0)
    });
    if !flagged {
        return false;
    }
    maps_is_empty(proc_root, pid)
}

/// True when `{proc_root}/<pid>/maps` reads zero bytes: no user
/// mappings. Fail-closed (false) on any open or read error.
fn maps_is_empty(proc_root: &Path, pid: u32) -> bool {
    let mut file = match std::fs::File::open(proc_root.join(pid.to_string()).join("maps")) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut byte = [0u8; 1];
    matches!(std::io::Read::read(&mut file, &mut byte), Ok(0))
}

/// True when `pid` may arrive as a newcomer this tick: its task is provably
/// running — any non-dead state, or a zombie/dying state whose own stat
/// line still counts live threads (field 20 >= 2, a leader that called
/// `pthread_exit` while workers run) — or its stat line cannot prove death
/// (unreadable without a tracked generation, malformed, or field 20
/// missing — fail-closed, as before). Dead only when the same line reads
/// `Z`/`X` with field 20 (`num_threads`) at 1 or less: a whole-group
/// zombie, reaped or lingering, never a live leader. Re-marking an ended
/// generation as a newcomer files a spurious prune gap at reap for a
/// fully-tracked generation. An unreadable pid with a tracked
/// generation — open admission, pending removal, or closed admission whose
/// view already settled — is treated as the same dying generation: a
/// *running* new generation is always stat-readable, so running reuse always
/// stays markable. A reuse that already died and was reaped between ticks is
/// unreadable and skips here; its exit gaps through the unmatched-exit path
/// when the record drains, and may be absorbed silently when the record
/// never drains (double-death plus reuse inside one tick is the
/// documented residual edge). A readdir race may still list a just-reaped
/// pid after its view settled; the retained admission tells it apart from a
/// true arrival.
/// `admitted_pid_counts` carries every admitted pid with its admission
/// count, open or closed; the tick reads the incrementally kept map
/// instead of rebuilding the set from every admission on record.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn newcomer_arrival_possible(
    proc_root: &Path,
    pid: u32,
    admitted_pid_counts: &BTreeMap<u32, usize>,
) -> bool {
    let Ok(stat) = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")) else {
        return !admitted_pid_counts.contains_key(&pid);
    };
    let Some(end) = stat.rfind(')') else {
        return !admitted_pid_counts.contains_key(&pid);
    };
    let mut fields = stat[end + 1..].split_whitespace();
    if !fields
        .next()
        .is_some_and(crate::process::stat_state_is_dead)
    {
        return true;
    }
    // A zombie/dying state word alone does not prove the generation ended:
    // a leader that called `pthread_exit` while workers run reads `Z` for
    // its whole life. Dead only when the same line's field 20
    // (`num_threads`) reads 1 or less; a missing or malformed field
    // arrives (fail-closed: the exit record still judges the gap).
    let threads = fields.nth(16).and_then(|field| field.parse::<u64>().ok());
    !matches!(threads, Some(count) if count <= 1)
}

/// Deep-scan selection with kernel threads excluded first: threads with
/// no user address space never consume cap slots. Every excluded pid is
/// counted on the pass budget's kernel-thread note, and the rest select
/// by provider rarity — tiered by the pass cursor's tiers when any member
/// was recorded (groups holding never-scanned pids first, then
/// all-scanned groups), pure rarity for empty tiers. The three selection
/// call sites (capture, system inspect, cgroup inventory) share this; the
/// exclusion predicate above stays separately pinned.
pub(crate) fn select_excluding_kernel_threads(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    proc_root: &Path,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    let excluded = kernel_thread_exclusions(sweep, unavailable, proc_root);
    select_excluding_given(sweep, &excluded, cap, budget, tiers)
}

/// The selection half of [`select_excluding_kernel_threads`] over an
/// already-classified exclusion set: each excluded pid is counted on the
/// budget's kernel-thread note, the rest select by rarity (tiered when
/// the cursor recorded any member).
pub(crate) fn select_excluding_given(
    sweep: &SweepSnapshots,
    excluded: &BTreeSet<u32>,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    if tiers.identity_checks != 0 {
        budget.charge(tiers.identity_checks);
    }
    for _ in excluded {
        budget.note_kernel_thread_absence();
    }
    let eligible: SweepSnapshots = sweep
        .iter()
        .filter(|(pid, _)| !excluded.contains(pid))
        .cloned()
        .collect();
    if tiers.examined.is_empty() && tiers.retry.is_empty() && tiers.demoted.is_empty() {
        select_deep_scan_candidates(&eligible, cap)
    } else {
        select_fresh_first_candidates(&eligible, cap, tiers)
    }
}

/// Rotation's fairness-tiered variant of the selection above: identical
/// grouping, global rarity census, and group order — but within each group
/// the representative is the lowest never-evicted member (falling back to
/// the lowest stale one), and unmapped pids trail fresh-first, pid order
/// within each tier. Rarity still beats pid order across groups, so a rare
/// provider is always reached first; within a class, never-scanned pids
/// beat re-scans, so rotation covers every pid instead of churning the
/// lowest evictees back ahead of higher never-scanned ones. With no stale
/// pids this agrees with `select_deep_scan_candidates` exactly.
fn select_rotation_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
    stale: &BTreeSet<u32>,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        let mut pids: Vec<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        return pids;
    }
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    // `partition` preserves the sorted order within each tier.
    let (fresh_unmapped, stale_unmapped): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(|pid| !stale.contains(pid));
    ordered
        .into_iter()
        .map(|(_, members)| {
            members
                .iter()
                .copied()
                .find(|pid| !stale.contains(pid))
                .unwrap_or(members[0])
        })
        .chain(fresh_unmapped)
        .chain(stale_unmapped)
        .take(max_pids)
        .collect()
}

/// Freshness-tiered deep-scan selection for multi-pass inventory: groups
/// holding at least one never-scanned pid come first (rarity-ordered),
/// then all-scanned groups (rarity-ordered), each represented by its
/// lowest never-scanned member. A newcomer group ranked below the
/// pure-rarity cut is still selected once earlier passes scanned the
/// incumbents, so a stable sweep cannot starve it across passes. With
/// nothing scanned this agrees with rarity selection exactly.
/// Under-cap members order by the pass cursor: never-attempted first,
/// then cut-short retries, then demoted members, then examined ones —
/// so a budget cut lands on already-examined members first and the
/// refused tail retries first next pass.
pub(crate) fn select_fresh_first_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        return tiers.order_under_cap(&sweep.iter().map(|(pid, _)| *pid).collect::<Vec<_>>());
    }
    let scanned = tiers.scanned_equivalent();
    // Same exact-maps grouping and census as rarity selection.
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    // `partition` preserves the sorted order within each tier.
    let (fresh_unmapped, stale_unmapped): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(|pid| !scanned.contains(pid));
    let (fresh_groups, stale_groups): (Vec<_>, Vec<_>) = ordered
        .into_iter()
        .partition(|(_, members)| members.iter().any(|pid| !scanned.contains(pid)));
    fresh_groups
        .into_iter()
        .chain(stale_groups)
        .map(|(_, members)| {
            members
                .iter()
                .copied()
                .find(|pid| !scanned.contains(pid))
                .unwrap_or(members[0])
        })
        .chain(fresh_unmapped)
        .chain(stale_unmapped)
        .take(max_pids)
        .collect()
}

/// Categorical over-cap diagnostic: the actual selected count out of the
/// enumerated count, the cap, and the selection method. Selection is
/// provider-rarity order, not a pid prefix, so the message must never say
/// "first N". Never names pids or paths. Refresh passes only new candidates
/// (known views excluded); it must not claim successful scans.
/// Capture discovery's published over-cap record. `inspect --system` and
/// `inventory --system` publish their own (C1b): past the cap they
/// attribute unselected processes by exact maps identity, so their record
/// says what remained unexamined instead.
pub(crate) fn scan_cap_reason(total: usize, selected: usize, cap: usize, live: bool) -> String {
    if live {
        let noun = if selected == 1 {
            "new candidate"
        } else {
            "new candidates"
        };
        format!(
            "{total} processes in scope; live discovery selected {selected} {noun} for deep scanning by provider rarity (limit {cap})"
        )
    } else {
        format!(
            "{total} processes in scope; discovery selected {selected} for deep scanning by provider rarity (limit {cap}); unselected processes may contain undiscovered providers"
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MapsSnapshot {
    Read(Vec<MapEntry>),
    Unavailable,
}

/// Phase-1 maps snapshots, shared with `inspect --system`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MapsSweep {
    snapshots: Vec<(u32, MapsSnapshot)>,
}

/// One maps snapshot per swept pid (empty when unavailable).
pub(crate) type SweepSnapshots = Vec<(u32, Vec<MapEntry>)>;

impl MapsSweep {
    fn record(&mut self, pid: u32, result: Result<Vec<MapEntry>, String>) {
        let snapshot = match result {
            Ok(entries) => MapsSnapshot::Read(entries),
            Err(_) => MapsSnapshot::Unavailable,
        };
        self.snapshots.push((pid, snapshot));
    }

    fn attempted(&self) -> usize {
        self.snapshots.len()
    }

    fn read(&self) -> usize {
        self.snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Read(_)))
            .count()
    }

    fn unavailable_skip(&self) -> Option<Skipped> {
        let unavailable = self.attempted() - self.read();
        (unavailable != 0).then(|| Skipped {
            subject: "process maps sweep".into(),
            reason: format!(
                "maps snapshots unavailable for {unavailable} of {} attempted processes; provider presence remains unknown",
                self.attempted()
            ),
        })
    }

    /// Rarity ordering consumes advisory hints only. Unknown snapshots stay
    /// eligible as individual candidates, alongside successful snapshots
    /// with no provider hint. This projection is never mapping or absence
    /// authority: an admitted deep scan acquires its own retained view.
    /// Return the gap with the hints so both callers publish it even when
    /// none of these candidates can receive a deep-scan slot.
    pub(crate) fn into_selection(self) -> (SweepSnapshots, Option<Skipped>) {
        let (hints, _, skipped) = self.into_selection_with_unavailable();
        (hints, skipped)
    }

    /// [`Self::into_selection`] plus the pids whose snapshot was
    /// unavailable: C1b must not read an unavailable snapshot as a process
    /// mapping nothing.
    pub(crate) fn into_selection_with_unavailable(
        self,
    ) -> (SweepSnapshots, BTreeSet<u32>, Option<Skipped>) {
        let skipped = self.unavailable_skip();
        let unavailable: BTreeSet<u32> = self
            .snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Unavailable))
            .map(|(pid, _)| *pid)
            .collect();
        let hints = self
            .snapshots
            .into_iter()
            .map(|(pid, snapshot)| {
                let hints = match snapshot {
                    MapsSnapshot::Read(entries) => entries,
                    MapsSnapshot::Unavailable => Vec::new(),
                };
                (pid, hints)
            })
            .collect();
        (hints, unavailable, skipped)
    }
}

/// Phase 1 reads every in-scope pid's maps snapshot with bounded I/O and
/// parsing, without decode or view allocation. Failed or budget-refused
/// snapshots remain unavailable, independently of later deep-scan selection.
/// Shared with `inspect --system`.
///
/// C7 A4: the reads are sharded by contiguous pid ranges across the
/// observer's CPUs ([`sweep_shards`](crate::discovery::sweep_shards)),
/// with every budget charge replayed in pid order, so the sweep is the
/// serial one result for result; `P11SCOPE_SHARD_THREADS=1` runs the
/// serial loop itself.
pub(crate) fn sweep_process_maps(pids: &[u32], budget: &mut CaptureWorkBudget) -> MapsSweep {
    let shards = sweep_shards::shard_count(pids.len(), sweep_shards::shard_threads());
    let mut sweep = sweep_process_maps_with(
        pids,
        budget,
        shards,
        MapsReadLimits::LIVE,
        &|pid| std::fs::File::open(format!("/proc/{pid}/maps")),
        &crate::attach::monotonic_ns,
    );
    // Keep the sharded common path untouched. An empty leader read may be
    // a Z boundary too. Every such row starts unknown before the serial,
    // globally charged classification/proof; stop never leaves empty success.
    let deadline = process::cold_filesystem_deadline(budget);
    for (pid, snapshot) in &mut sweep.snapshots {
        if matches!(snapshot, MapsSnapshot::Read(maps) if !maps.is_empty()) {
            continue;
        }
        let initial = match std::mem::replace(snapshot, MapsSnapshot::Unavailable) {
            MapsSnapshot::Read(maps) => Ok(maps),
            MapsSnapshot::Unavailable => Err("initial process maps unavailable".into()),
        };
        if let Ok(maps) = complete_maps_snapshot(*pid, initial, budget, deadline) {
            *snapshot = MapsSnapshot::Read(maps);
        }
    }
    sweep
}

/// Shared initial/reconcile completion. Generic successful empty snapshots
/// stay valid for a noncold leader, but a Z leader needs actual survivor maps.
/// Stopped or unclassifiable rows remain unknown, without uncharged metadata.
fn complete_maps_snapshot(
    pid: u32,
    initial: Result<Vec<MapEntry>, String>,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    if matches!(&initial, Ok(maps) if !maps.is_empty()) {
        return initial;
    }
    if let Some(reason) = budget.stopped_now() {
        return Err(reason.into());
    }
    if std::time::Instant::now() >= deadline {
        return Err("cold maps snapshot stage deadline exhausted".into());
    }
    if !process::snapshot_leader_is_zombie(pid, budget, deadline)? {
        return initial;
    }
    // No path below can recover the original empty snapshot on refusal.
    let maps = read_cold_maps_snapshot(pid, budget, deadline)?;
    if maps.is_empty() {
        return Err("cold member maps remain unavailable or empty".into());
    }
    Ok(maps)
}

fn read_cold_maps_snapshot(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    process::with_cold_snapshot_filesystem(pid, budget, deadline, |filesystem, budget| {
        let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
        read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
    })
}

/// [`sweep_process_maps`] with its shard count, read bounds, opener and
/// clock supplied (tests).
pub(crate) fn sweep_process_maps_with<R, O, C>(
    pids: &[u32],
    budget: &mut CaptureWorkBudget,
    shards: usize,
    limits: MapsReadLimits,
    open: &O,
    now: &C,
) -> MapsSweep
where
    R: std::io::Read,
    O: Fn(u32) -> std::io::Result<R> + Sync,
    C: Fn() -> Option<u64> + Sync,
{
    let mut sweep = MapsSweep::default();
    sweep_shards::sweep_maps(
        pids,
        budget,
        shards,
        limits,
        open,
        now,
        &mut |pid, result| {
            sweep.record(pid, result);
        },
    );
    sweep
}

/// One tick's loader-arm/export order, newcomers first (scan-1k guard
/// priority lane): every view in `new_view_ids` — late arrivals, possibly
/// carrying a brand-new provider file — before every other view in
/// `refreshed` (the initial backlog), views order within each tier. Indices
/// into `view_order`; ids missing from it (retired before the tick) are
/// skipped. Membership is the unchanged refreshed-or-new set; with no
/// newcomers the order is the unchanged FIFO.
pub(crate) fn order_tick_arms_newcomers_first(
    view_order: &[ProcessViewId],
    refreshed: &BTreeSet<ProcessViewId>,
    new_view_ids: &BTreeSet<ProcessViewId>,
) -> Vec<usize> {
    let mut newcomers = Vec::new();
    let mut backlog = Vec::new();
    for (index, id) in view_order.iter().enumerate() {
        if new_view_ids.contains(id) {
            newcomers.push(index);
        } else if refreshed.contains(id) {
            backlog.push(index);
        }
    }
    newcomers.extend(backlog);
    newcomers
}

/// Discovery for one capture: scan the scope, read and corroborate any manifests,
/// merge into one plan, pin every object, and record how all of it was found.
/// Task 1.6 experiment switch, read once per discovery (read-only, so
/// parallel tests without the variable set always observe `false`).
fn broad_admit_from_env() -> bool {
    std::env::var_os("P11SCOPE_BROAD_ADMIT").is_some_and(|value| value == "1")
}

/// Retains a named capture's scope-resolution view with its scan
/// pending (view-collapse fix8 F3): an initial deferral (reserve,
/// handle budget, or pin wait) must pend the original generation for
/// a retry tick instead of terminating startup at the named-view
/// guard. The retained view keeps its pidfd custody — the retry tick
/// rescans the same generation through its bound refresh, never a
/// pid reopen — and the session starts over the pending view. No-op
/// without a held named view (non-named scopes, or an already-taken
/// view): their pids re-enumerate without a custody promise.
fn retain_named_view_pending(discovered: &mut Engine, named_view: &mut Option<ProcessView>) {
    let Some(view) = named_view.take() else {
        return;
    };
    // The ID pool is empty at initial discovery, so this retains;
    // a failure keeps today's terminal shape (plus the filed gap)
    // rather than installing an unowned view.
    if discovered.retain_view_id(view.id()).is_err() {
        return;
    }
    // Pushed before the refresh binds: the request owner is the
    // retained view, so the retry can only serve the original
    // generation. The queue is empty at initial discovery, so the
    // request is accepted; the handles-first mark is filed by the
    // deferring break beside this call.
    let pid = view.pid();
    discovered.views.push(view);
    discovered.request_refresh(pid, crate::attach::monotonic_ns());
}

/// Resolves the capture's `--prearm-module` inputs against the current pin
/// set (packet 6.13): like manifest resolution, a retired object simply
/// has no piece here, never a stale id.
fn resolve_prearm_pieces(
    prearm: Option<&PrearmInput>,
    pinned: &PinnedObjects,
) -> Vec<plan::PrearmPlanPiece> {
    prearm
        .map(|prearm| {
            prearm
                .inputs
                .iter()
                .filter_map(|input| {
                    pinned.id_for_prearm(input.key, &input.path).map(|object| {
                        plan::PrearmPlanPiece {
                            object,
                            key: input.key,
                            path: input.path.clone(),
                            proved: input.proved.clone(),
                            non_executable: input.non_executable.clone(),
                        }
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Modules whose offsets nothing corroborated, plus every `--manifest` ignored
/// as stale (§4.12 case 4). An ignored manifest never becomes a plan module, so
/// the filter cannot see it — and a stale manifest supplied for exactly the
/// provider the scan cannot read leaves that provider unobserved with nothing
/// else in the document to notice. Counted here, it forces `PARTIAL`.
fn uncorroborated_count(
    plan: &plan::AttachPlan,
    identity_mismatches: usize,
    manifest_fallbacks: usize,
) -> u64 {
    let uncorroborated = plan
        .modules
        .iter()
        .filter(|m| {
            (m.source.contains("manifest") || m.source.contains("prearm")) && !m.corroborated
        })
        .count();
    (uncorroborated + identity_mismatches + manifest_fallbacks) as u64
}

/// Whether the plan attaches `key`'s provider file: a module of that file
/// with a table, or a slot in its object. An exited process whose every
/// listed provider file passes left nothing unscanned.
fn plan_covers_file(plan: &plan::AttachPlan, key: &ObjectKey) -> bool {
    plan.modules.iter().any(|module| {
        module.key == *key
            && (!module.tables.is_empty()
                || plan.slots.iter().any(|slot| slot.object == module.object))
    })
}

/// Exact `(subject, reason)` identity of a scan gap. `record_object_skips`
/// and `merge_current` share this shape so a tombstone one writes the other
/// reads; a drift between the two would resurrect retired gaps.
fn scan_gap_key(skip: &Skipped) -> (String, String) {
    (skip.subject.clone(), skip.reason.clone())
}

/// Folds the scan's own object-level losses into the plan's skip list, where
/// `Evidence::verdict` already turns any skip into `PARTIAL`. Deduplicated:
/// a `--cgroup` scans every process in the tree, and one provider ten of them
/// map is one loss, not ten lines of the same one.
fn record_object_skips(
    plan: &mut plan::AttachPlan,
    skips: &[Skipped],
    tombstones: &mut BTreeSet<(String, String)>,
) {
    // Judged by capture end, so what an earlier batch already recorded is
    // re-judged too: the plan's skip list is only rebuilt when its sources are.
    // A gap contradicted once — the capture attached a full same-path table —
    // stays contradicted: the tombstone outlives the retirement that empties
    // the terminal plan, so a terminal record cannot resurrect the gap the
    // persistent counters still carry.
    let modules = std::mem::take(&mut plan.modules);
    plan.skipped.retain(|skip| {
        let key = scan_gap_key(skip);
        if scan_gap_this_capture_attached(&modules, skip) {
            tombstones.insert(key);
            return false;
        }
        !tombstones.contains(&key)
    });
    // Newly visible loss records in canonical (subject, reason) order —
    // the merge folds counters into a keyed losses map and projection
    // emits that map's order, so arrival order here would flip-flop
    // against projection order every arm and no commit could ever
    // reproduce its predecessor. Already-recorded entries keep their
    // positions; a late out-of-order arrival heals with one publish.
    // Tombstoned and newly contradicted gaps stay out, as above.
    let mut new: Vec<&Skipped> = skips
        .iter()
        .filter(|skip| {
            let key = scan_gap_key(skip);
            if tombstones.contains(&key) {
                return false;
            }
            if scan_gap_this_capture_attached(&modules, skip) {
                tombstones.insert(key);
                return false;
            }
            !plan.skipped.contains(skip)
        })
        .collect();
    new.sort_by(|a, b| (&a.subject, &a.reason).cmp(&(&b.subject, &b.reason)));
    new.dedup();
    for skip in new {
        plan.skipped.push(skip.clone());
    }
    plan.modules = modules;
}

/// A scan gap is contradicted only when the capture ends up attaching a full
/// table for the same path. This covers a module that was not mapped and one
/// that was mapped but empty in file-backed data; both can race a later load.
/// Judged by capture end, like §4.12 corroboration. Every other scan loss, and
/// a module that really did stay empty, is untouched.
fn scan_gap_this_capture_attached(modules: &[plan::ModuleSummary], skip: &Skipped) -> bool {
    (skip.reason == "not mapped in the target"
        || skip
            .reason
            .contains("no function table was found in its file-backed data"))
        && modules.iter().any(|module| {
            module.path == skip.subject && module.tables.iter().any(|table| table.entries > 0)
        })
}

/// The merge refuses an over-capacity module whole rather than attaching a
/// prefix (`plan::merge`). One provider over the ceiling must not cost the
/// capture the other providers could still have shared, so a refusal is
/// reported — it reaches `evidence.modules_skipped` and forces PARTIAL — rather
/// than aborting. It stays an error only when it leaves nothing to attach: an
/// empty capture whose emptiness was caused by a refusal is not the "no modules
/// discovered" case (spec §4.10) and must not read like it.
///
/// A proxy closure array waiting for a published table is not a capacity
/// refusal: it attaches nothing yet whatever the free capacity, and the
/// providers it forwards to attach as they load. A capture whose only gaps
/// are such closures starts, PARTIAL, like one with nothing mapped yet.
fn refusal_error(plan: &plan::AttachPlan) -> Option<String> {
    // Reads the public gap list, not the merge-time kinds: the start gate
    // also judges hand-built plans, which carry gaps without refused
    // records. The pause-seed check beside it decides on types.
    let refused = plan
        .modules_skipped
        .iter()
        .find(|skipped| !plan::is_closure_awaiting_publication(&skipped.reason))?;
    plan.slots.is_empty().then(|| {
        format!(
            "every module discovery found was refused at the {} attach-slot ceiling, \
             leaving nothing to attach - first refusal: {} - {}",
            p11scope_ebpf_common::MAX_SLOTS,
            refused.subject,
            refused.reason
        )
    })
}

/// Whether a count-only seed with no plan owner is terminal for this
/// pause cycle. A module admitted only through tables it later publishes
/// has no plan owner until then, by construction: its gap is already named
/// in the candidate, and its export hooks still attach below, so a later
/// return can publish it. Its seed is terminal for this cycle, not
/// incomplete work. Keyed on the merge-time refusal kind and the exact
/// object — rewording the gap text cannot change this decision.
fn seed_without_owner_is_terminal(candidate: &LiveCandidate, seed: &CountOnlySeedWork) -> bool {
    // Either source proves an awaiting-publication closure: the typed
    // refusal kind, or the skip record's own subject and reason.
    candidate.plan.object_awaits_publication(seed.object)
        || seed_object_is_unadmitted_closure(&candidate.plan, seed)
}

/// Placement of one count-only seed against the candidate plan: the
/// loader hook's per-seed verdict, shared by the seed loop so the
/// terminal-or-partial mapping stays pinned in one place.
#[derive(Debug, PartialEq, Eq)]
enum SeedPlacement {
    /// The seed needs no plan work: an unpublished closure's seed is
    /// terminal for the cycle.
    Terminal,
    /// The seed placed a provisional slot (or needed none).
    Placed,
    /// The seed is a counted incompleteness with this cause.
    Partial(&'static str),
}

fn place_count_only_seed(candidate: &mut LiveCandidate, seed: &CountOnlySeedWork) -> SeedPlacement {
    let (first, second) = {
        let mut owners = candidate
            .plan
            .modules
            .iter()
            .filter(|module| module.object == seed.object);
        (
            owners.next().map(|module| module.id),
            owners.next().is_some(),
        )
    };
    let Some(module) = first else {
        if seed_without_owner_is_terminal(candidate, seed) {
            return SeedPlacement::Terminal;
        }
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    };
    if second {
        return SeedPlacement::Partial(
            "a C_GetFunctionList seed had no unique candidate module owner",
        );
    }
    match candidate
        .plan
        .add_provisional_get_function_list(plan::ProvisionalGetFunctionList {
            module,
            object: seed.object,
            object_path: seed.object_path.clone(),
            file_offset: seed.file_offset,
        }) {
        Ok(Some(slot)) => {
            candidate.delta.new.push(slot);
            SeedPlacement::Placed
        }
        Ok(None) => SeedPlacement::Placed,
        Err(_) => SeedPlacement::Partial(
            "a C_GetFunctionList seed could not be added to the candidate plan",
        ),
    }
}

impl Engine {}

/// The `discovery[]` record: what was found, where it was found, and how well
/// the two sources agreed. Identity is `{dev, ino, sha256}` — a path here is
/// only the label the source that saw it used, and for anything the scan found
/// that label lives in the *target's* mount namespace.
///
/// Total over its inputs: a planned object whose pin vanished before
/// evidence rendered (file churn between planning and publication)
/// leaves its row and files a named gap in the returned Vec instead
/// of panicking the live render path. Callers file those gaps into
/// history losses, which disclose them and force PARTIAL.
const PLANNED_OBJECT_WITHOUT_PIN_SUBJECT: &str = "planned provider object";
const MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT: &str = "manifest object fallback";

/// Where one pin-omission gap came from: enough to re-identify the planned
/// object at capture end and prove nothing was lost while it was omitted.
/// Module rows anchor on the stable module id plus the plan-row key;
/// slot rows anchor on the append-only slot index plus the object id
/// (slots carry no key of their own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinGapProvenance {
    pub module_id: plan::ModuleId,
    pub object: PinnedObjectId,
    pub key: Option<ObjectKey>,
    pub slot_index: Option<u32>,
    pub path: String,
}

/// One `discovery_evidence` gap with optional pin-omission provenance.
/// `None` marks gaps outside the planned-object class (manifest fallback
/// replacement pins), which never settle.
#[derive(Debug)]
pub(crate) struct PinEvidenceGap {
    pub skip: Skipped,
    pub provenance: Option<PinGapProvenance>,
    /// The dropped-slot arm only: the live slot pin's full opened
    /// identity at filing (the filing filter proves the pin present;
    /// `None` for an unhashed pin, whose gap stays a skip). Every other
    /// arm leaves this `None` and resolves baselines at recording.
    pub slot_baseline: Option<PinnedTimingKey>,
    /// True only for the dropped-slot context subtype (hg F2): the gap
    /// needs the publisher module's baseline in addition to the slot's.
    pub dropped_slot: bool,
}

/// Pin-omission filing sites. Every site files
/// [`PLANNED_OBJECT_WITHOUT_PIN_SUBJECT`] into history losses and records
/// a [`PinOmissionWindow`]; every window settles at capture end
/// ([`Engine::settle_healed_pin_omissions`]) or stands as a skip.
/// Each site's baseline (the pre-omission identity the rejoin must
/// equal like-for-like; no baseline means the skip stands permanently):
/// - initial plan build (S2): `discovery_evidence` pin gaps (row planned
///   before its first pin lands); module rows resolve the just-bound
///   module registry, orphan slots are unprovable;
/// - `merge_current` projection merges (S1): same, per merge; module
///   rows resolve the stable module registry, orphan slots are
///   unprovable;
/// - start-publication rollback restore (S3): same; module rows resolve
///   the pre-attempt module registry, orphan slots are unprovable;
/// - `live_candidate` module omission (S4): committed row dropped from
///   the candidate while pinless with a live owner; baseline is the
///   committed pin the candidate replaces;
/// - `live_candidate` slot omission (S5): orphan pinless slot of a kept
///   module; baseline is the committed slot pin. Currently unreachable
///   (extend retains every committed slot, so the absence check never
///   passes); kept defensive and tested directly via
///   `file_live_slot_omissions`;
/// - dropped-slot context (in `discovery_evidence`, hg F2): a
///   pin-bearing slot dropped with its module; baseline is the slot's
///   live pin at filing plus the publisher module's registry key.
///
/// A pin still missing at capture end never heals, so its gap stands.
/// The manifest-fallback subject is a sibling class (manifest replacement
/// pins need manifest-expectation proof) and never settles here.
fn discovery_evidence(
    plan: &plan::AttachPlan,
    pinned: &PinnedObjects,
    counters: &DiscoveryCounters,
    prearm: &crate::prearm_module::PrearmState,
    learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
) -> (render::DiscoveryEvidence, Vec<PinEvidenceGap>) {
    fn missing_pin_gap(provenance: PinGapProvenance, path: &str) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(path),
                ),
            },
            provenance: Some(provenance),
            slot_baseline: None,
            dropped_slot: false,
        }
    }
    fn dropped_slot_gap(
        provenance: PinGapProvenance,
        slot_baseline: Option<PinnedTimingKey>,
        path: &str,
    ) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned slot object '{}' dropped with its unrenderable module; its calls are unattributed",
                    crate::render::escape_controls(path),
                ),
            },
            provenance: Some(provenance),
            slot_baseline,
            dropped_slot: true,
        }
    }
    fn missing_replacement_gap(fallback: &ManifestFallback) -> PinEvidenceGap {
        PinEvidenceGap {
            skip: Skipped {
                subject: MANIFEST_FALLBACK_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "manifest {} object {} lost its replacement pin before evidence rendered; the fallback row is unattributed",
                    fallback.manifest, fallback.object,
                ),
            },
            provenance: None,
            slot_baseline: None,
            dropped_slot: false,
        }
    }
    let summary_of = |id, path: &str| {
        let pin = pinned.summary(id)?;
        Some(render::ObjectSummary {
            dev: (pin.key.device.major, pin.key.device.minor),
            ino: pin.key.inode,
            // Absent, not empty: nothing hashed it, so there is no digest to
            // report — an empty string would read as one.
            sha256: Some(pin.sha256.to_string()),
            path: if pin.path.is_empty() {
                path.to_string()
            } else {
                pin.path.to_string()
            },
            build_id: pin.build_id.map(str::to_string),
            identity_source: pin.identity_source,
            note: pin.note.map(str::to_string),
            sources: pinned.sources(id),
        })
    };
    let mut gaps: Vec<PinEvidenceGap> = Vec::new();
    // Fold split learned notes onto their same-file planned rows: a note
    // the exact pin-key join below misses may still name a planned
    // object across the proved pre-6.8 overlay split (fd-domain note
    // key vs maps-domain plan key). Resolved once per projection;
    // exact matches keep the fast path and never consult it. First
    // resolution wins per object (BTreeMap order): two notes resolving
    // to one object both name it, and the row carries one loader note.
    let planned_ids: Vec<PinnedObjectId> = plan.modules.iter().map(|m| m.object).collect();
    let exact_keys: BTreeSet<ObjectKey> = plan
        .modules
        .iter()
        .filter_map(|m| pinned.summary(m.object).map(|pin| pin.key))
        .collect();
    // Adopted keys join only through the identity owner: a rejected
    // key, a dual adoption, or a live divergent claimant refuses the
    // attach here exactly as at terminal time, and the refused note
    // keeps its gapped terminal record instead of vanishing.
    let mut exact_notes: BTreeMap<PinnedObjectId, render::FirstLoadedBy> = BTreeMap::new();
    let mut split_notes: BTreeMap<PinnedObjectId, render::FirstLoadedBy> = BTreeMap::new();
    for (key, note) in learned {
        if exact_keys.contains(key) {
            if let Some(target) = pinned.resolve_exact_note_target(*key, &planned_ids) {
                exact_notes.entry(target).or_insert_with(|| note.clone());
            }
            continue;
        }
        if let Some(target) = pinned.resolve_split_note_target(*key, &planned_ids) {
            split_notes.entry(target).or_insert_with(|| note.clone());
        }
    }
    let modules = plan
        .modules
        .iter()
        .filter_map(|m| {
            let mut seen = BTreeSet::new();
            let objects: Vec<render::ObjectSummary> = plan
                .slots
                .iter()
                .filter(|s| {
                    plan.is_active(s.index) && s.module_ids.contains(&m.id) && seen.insert(s.object)
                })
                .filter_map(|s| {
                    summary_of(s.object, &s.object_path).or_else(|| {
                        gaps.push(missing_pin_gap(
                            PinGapProvenance {
                                module_id: m.id,
                                object: s.object,
                                key: None,
                                slot_index: Some(s.index),
                                path: s.object_path.clone(),
                            },
                            &s.object_path,
                        ));
                        None
                    })
                })
                .collect();
            let identity = summary_of(m.object, &m.path).or_else(|| {
                // The module row drops: its pin-bearing slot objects
                // (rendered above into a row that now vanishes) file
                // one context gap each, first occurrence wins on
                // shared objects; pinless ones already filed in the
                // objects loop. Each dropped slot carries its own slot
                // index, object, path and live-pin baseline: module
                // healing alone never settles a slot-object skip.
                let module_provenance = PinGapProvenance {
                    module_id: m.id,
                    object: m.object,
                    key: Some(m.key),
                    slot_index: None,
                    path: m.path.clone(),
                };
                let mut gapped: Vec<PinnedObjectId> = Vec::new();
                for s in &plan.slots {
                    if !(plan.is_active(s.index) && s.module_ids.contains(&m.id)) {
                        continue;
                    }
                    if pinned.summary(s.object).is_none() || gapped.contains(&s.object) {
                        continue;
                    }
                    gapped.push(s.object);
                    gaps.push(dropped_slot_gap(
                        PinGapProvenance {
                            module_id: m.id,
                            object: s.object,
                            key: None,
                            slot_index: Some(s.index),
                            path: s.object_path.clone(),
                        },
                        pinned.owned_timing_key(s.object),
                        &s.object_path,
                    ));
                }
                gaps.push(missing_pin_gap(module_provenance, &m.path));
                None
            })?;
            let pre_copy_up = pinned.summary(m.object).is_some_and(|pin| pin.pre_copy_up);
            Some(render::DiscoveredModule {
                id: m.id,
                admission_class: m.admission_class,
                dev: identity.dev,
                ino: identity.ino,
                sha256: identity.sha256,
                path: m.path.clone(),
                build_id: identity.build_id,
                layer: pre_copy_up.then_some(render::ModuleLayer::PreCopyUp),
                objects,
                sources: m.source.split('+').collect(),
                corroborated: m.corroborated,
                // Every outcome recorded against this object, not the first:
                // `--manifest` is repeatable, and two manifests naming one
                // object would otherwise render one outcome beside a
                // `corroborated` the other produced.
                corroboration: corroboration_of(counters, m),
                tables: m.tables.clone(),
                interfaces: m.interfaces,
                skipped: m.skipped.iter().map(render::capture_skipped_out).collect(),
                // Discovery emits only the watch (R2-D1-5 stage rule);
                // attach keys merge at evidence assembly.
                watch: prearm.get(m.object).map(|watch| watch.render()),
                attached_at_ns: None,
                unobserved_windows: None,
                coverage_retired_folded: None,
                first_attached_at_ns: None,
                first_attach_points: None,
                first_loaded_by: pinned.summary(m.object).and_then(|_| {
                    exact_notes
                        .get(&m.object)
                        .cloned()
                        .or_else(|| split_notes.get(&m.object).cloned())
                }),
            })
        })
        .collect();
    let manifest_object_fallbacks = counters
        .manifest_fallbacks
        .iter()
        .filter_map(|fallback| {
            let replacement = pinned.summary(fallback.replacement).or_else(|| {
                gaps.push(missing_replacement_gap(fallback));
                None
            })?;
            Some(render::ManifestObjectFallback {
                manifest: fallback.manifest,
                object: fallback.object,
                reason: fallback.reason.label(),
                replacement: render::ManifestReplacement {
                    dev: (replacement.key.device.major, replacement.key.device.minor),
                    ino: replacement.key.inode,
                    sha256: replacement.sha256.to_string(),
                },
            })
        })
        .collect();
    (
        render::DiscoveryEvidence {
            modules,
            conflicts: counters.conflicts,
            uncorroborated: counters.uncorroborated,
            module_ambiguous: plan.module_ambiguous as u64,
            uncorroborated_candidates: plan.uncorroborated_candidates,
            modules_skipped: plan.modules_skipped.iter().map(skipped_out).collect(),
            manifest_object_fallbacks,
            scan_unavailable: counters.scan_unavailable.map(str::to_string),
            scan_ms: counters.scan_ms,
            ..render::DiscoveryEvidence::default()
        },
        gaps,
    )
}

/// Every §4.12 outcome recorded against this module's object — one per
/// `--manifest` that named it, plus one `agreed` when pre-arm and scan meet
/// with no manifest naming the object. Empty only when neither did, which
/// the record states as `single_source` rather than as silence.
fn corroboration_of(counters: &DiscoveryCounters, m: &plan::ModuleSummary) -> Vec<&'static str> {
    let recorded: Vec<&'static str> = counters
        .corroboration
        .iter()
        .filter(|(objects, _)| objects.contains(&m.object))
        .map(|(_, label)| *label)
        .collect();
    if !recorded.is_empty() {
        return recorded;
    }
    vec![
        if !m.source.contains("manifest") && !m.source.contains("prearm") {
            "single_source"
        } else if m.corroborated {
            "agreed"
        } else {
            "uncorroborated"
        },
    ]
}

fn skipped_out(s: &Skipped) -> render::SkippedOut {
    render::SkippedOut {
        name: s.subject.clone(),
        reason: s.reason.clone(),
    }
}

fn corroboration_label(outcome: Corroboration) -> &'static str {
    match outcome {
        Corroboration::Uncorroborated => "uncorroborated",
        Corroboration::Agreed => "agreed",
        Corroboration::Conflict => "conflict",
        Corroboration::ScanEmpty => "scan_empty",
        Corroboration::IdentityMismatch => "identity_mismatch",
    }
}

fn manifest_outcome_locator(
    manifest: &Manifest,
    pins: &PinnedObjects,
) -> Option<ManifestOutcomeLocator> {
    let mut modules = manifest
        .objects
        .iter()
        .filter(|object| object.path == manifest.module_path);
    let object = modules.next()?;
    if modules.next().is_some() {
        return None;
    }
    let id = pins.id_for_path(&object.path)?;
    let summary = pins.summary(id)?;
    Some(ManifestOutcomeLocator {
        key: summary.key,
        path: object.path.clone(),
    })
}

fn pending_corroboration(
    view: Option<&ScanView<'_>>,
    manifest: &Manifest,
    manifest_pins: &PinnedObjects,
    label: &'static str,
) -> Result<PendingCorroboration> {
    let owners: Vec<_> = view
        .map(|view| {
            view.modules
                .iter()
                .map(|module| OutcomeOwner::Scan(ScanOutcomeLocator::module(module)))
                .collect()
        })
        .unwrap_or_else(|| {
            manifest_outcome_locator(manifest, manifest_pins)
                .map(OutcomeOwner::Manifest)
                .into_iter()
                .collect()
        });
    if owners.is_empty() {
        bail!(
            "an accepted manifest outcome had no exact opened object instance to bind after reconciliation"
        );
    }
    Ok(PendingCorroboration { owners, label })
}

fn resolve_outcome_owner(
    owner: &OutcomeOwner,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
) -> Option<PinnedObjectId> {
    match owner {
        OutcomeOwner::Scan(locator) => {
            let mut matching = modules.iter().filter(|module| {
                module.scanned.view == locator.view
                    && module.scanned.key == locator.key
                    && target_paths_equal(&module.scanned.path, &locator.path)
            });
            let module = matching.next()?;
            matching.next().is_none().then_some(module.object)
        }
        OutcomeOwner::Manifest(locator) => pinned.id_for_manifest(locator.key, &locator.path),
    }
}

fn bind_pending_corroboration(
    pending: Vec<PendingCorroboration>,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
    counters: &mut DiscoveryCounters,
) -> Result<BTreeSet<PinnedObjectId>> {
    let mut corroborated = BTreeSet::new();
    for outcome in pending {
        let objects: Option<BTreeSet<_>> = outcome
            .owners
            .iter()
            .map(|owner| resolve_outcome_owner(owner, modules, pinned))
            .collect();
        let Some(objects) = objects.filter(|objects| !objects.is_empty()) else {
            bail!(
                "an accepted manifest outcome lost its exact final object during identity reconciliation"
            );
        };
        if matches!(outcome.label, "agreed" | "conflict") {
            corroborated.extend(&objects);
        }
        counters.corroboration.push((objects, outcome.label));
    }
    Ok(corroborated)
}

const STALE_VIEW_REASON: &str = "accepted process generation changed during attach preparation; its discovery claims were removed";

/// The record a failed post-detach terminal drain publishes. It announces a
/// *retry*, so it is only true while the journal that owes it is still
/// pending; `settle_terminal_drain` judges it at capture end.
const TERMINAL_DRAIN_SUBJECT: &str = "live loader retirement";
/// Records one live drain takes off the private discovery ring before it
/// returns to a caller that checks duration, signal and pause deadline. The
/// 2 MiB ring holds ~2,260 records, so one quantum covers about a ninth of
/// a full ring; the every-tick staging (RB-2) and the 4,096-item staging
/// FIFO absorb bursts between drains. What the producer wrote during the
/// drain itself is reported as an incomplete drain, never as an empty ring,
/// and any overflow it causes is the producer's `ring_loss`.
pub(crate) const LIVE_DISCOVERY_DRAIN_QUANTUM: usize = 256;

/// Discovery quanta one live frame collects before it applies them (RB-2).
/// The ring is now staged on every tick, but a frame that applied one
/// 256-item quantum a second fell behind any host producing more lifecycle
/// records than that, and the backlog then overflowed into ring loss.
/// Sixteen quanta, 4,096 items — the staging capacity — per frame; anything
/// left stays queued in ring order for the next frame.
pub(crate) const LIVE_DISCOVERY_FRAME_QUANTA: usize = 16;

/// Shared userspace allowance for ordinary discovery records (H5): pending
/// Engine records plus session-staged records plus the fresh records one
/// frame pulls — one allowance, so the staging FIFO capacity is its single
/// source. Terminal-authority batches stay outside this in-Engine bound so
/// terminal completion can never deadlock behind it; the full cross-owner
/// credit audit (including pause-held records) needs the coordinator-owned
/// credit module outside this slice's lease.
pub(crate) const DISCOVERY_HELD_CAP: usize = crate::attach::DiscoveryStage::CAPACITY;

/// How long one live discovery frame may work before it defers the rest of
/// its records, deferred loader scans, loader arming and export attach to
/// the next frame (H-1). A frame used to run all of it with no clock check —
/// 4-5.6 s ticks were measured — while EVENTS, signals, pause stops and
/// first-use attach waited. 100 ms is a tenth of the default profile frame
/// and half the trace frame; one item already started is always finished,
/// so a frame overruns by at most one item. Pause cycles and terminal
/// drains are never bounded by it: they must finish their causal work.
pub(crate) const LIVE_FRAME_WORK_BUDGET_NS: u64 = 100_000_000;

/// Starvation bound for the H-1 frame budget: after this many consecutive
/// live frames that ended with work deferred, the next frame runs its
/// inventory tick to completion (deep-scan quantum and admission bound
/// still apply). Without it a busy host whose record inflow or candidate
/// build exceeds one frame budget never admits or arms a late provider.
pub(crate) const MAX_DEFERRED_LIVE_FRAMES: u64 = 2;

/// The one loss an under-cap polling rescan can reveal (F1): a provider-free
/// process is never armed for loader events, so a provider it loads is found
/// only by the next poll, and calls to it before then went unobserved. A poll
/// that finds nothing lost nothing and publishes nothing.
pub(crate) const POLLED_PROVIDER_LOSS: &str = "a polling rescan found a provider in a process that was not armed for loader events; calls to it before this rescan were not observed";
/// Frame-budget deferral (H-1) delays work, it does not drop it (F4): it is
/// counted in `scheduling.discovery_deferrals`. Only work the terminal drain
/// still left undone is a loss.
/// A process already running when the capture started never called its
/// hooked manifest getter while watched.
pub(crate) const GETTER_NO_RETURN: &str = "a process running before the capture never called its hooked manifest getter; calls through a function table it fetched before the capture, if any, were not counted";

pub(crate) const UNFINISHED_DEFERRAL_LOSS: &str =
    "discovery work deferred by a frame budget was never completed before the capture ended";
const DISCOVERY_DRAIN_BACKLOG_REASON: &str =
    "the live discovery drain stopped at its work quantum with records still queued";
const DISCOVERY_CAPACITY_BLOCKED_REASON: &str =
    "the live discovery drain stopped at the shared storage allowance with records still unread";
const TERMINAL_DRAIN_RETRY_REASON: &str = "the post-detach private discovery drain failed; the exact terminal batch remains \
     tombstoned for retry";

/// The one published record for scope members discovery could not read.
/// Deduplication is per exact `(subject, reason)` pair, so the pid, the view
/// and the error text are diagnostics and must stay out of both: carrying them
/// there gave a `--cgroup` capture one public record per short-lived
/// subprocess, a count that tracks the workload's fork rate and no loss.
const UNREADABLE_MEMBER_SUBJECT: &str = "process view";
const UNREADABLE_MEMBER_REASON: &str = "a process in scope could not be retained or scanned before it changed; a provider \
     only that generation mapped was never discovered";

/// Pinned by `scan_pin_diagnostics_escape_target_controls`. Production stderr
/// now aggregates through `DiscoveryNoiseAggregator` (Task 3.2); this format
/// survives only as the oracle for the escaping contract.
#[cfg(test)]
fn format_discovery_skip(subject: &str, reason: &str) -> String {
    format!(
        "p11scope: discovery skipped {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// Pinned by `unreadable_member_diagnostics_escape_target_controls`.
/// Production no longer prints per-pid lines (Task 3.2 aggregates scrubbed).
#[cfg(test)]
fn format_unreadable_member(pid: u32, detail: &str) -> String {
    format!(
        "p11scope: discovery skipped pid {pid}: {}",
        render::escape_controls(detail)
    )
}

fn format_module_refusal(subject: &str, reason: &str) -> String {
    // The stderr verdict agrees with the report: a partially covered
    // module (growth kept, closure prefix, provider prefix) is named
    // partial, never refused. Whole refusals keep their verb.
    let verb = if crate::plan::is_partial_coverage(reason) {
        "module partially covered"
    } else {
        "module refused"
    };
    format!(
        "p11scope: {verb}: {} - {}",
        render::escape_controls(subject),
        render::escape_controls(reason)
    )
}

/// The default-verbosity aggregate for whole capacity refusals: one line
/// naming the provider files no slot watched, so a reader without `-v`
/// still sees the real gaps. `None` when nothing was refused whole.
fn format_capacity_refusal_summary(refused: &[&str]) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    let names: Vec<String> = refused
        .iter()
        .take(3)
        .map(|name| render::escape_controls(name).into_owned())
        .collect();
    let mut line = format!(
        "p11scope: {} provider file(s) not watched (attach slots): {}",
        refused.len(),
        names.join(", ")
    );
    if refused.len() > 3 {
        line.push_str(&format!(" and {} more", refused.len() - 3));
    }
    line.push_str(" - see Module gaps in the report");
    Some(line)
}

/// The default-verbosity line for a host-sized attach-slot ceiling: one
/// plain line naming the effective ceiling, the compiled ceiling and the
/// budget inputs. `None` when the ceiling loaded unchanged.
fn format_slot_sizing_summary(sizing: &crate::capacity::SlotSizing) -> Option<String> {
    if !sizing.downsized() {
        return None;
    }
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    Some(format!(
        "p11scope: attach slots sized to {} of {} (STATS budget {} MiB at {} possible CPUs, {} GiB RAM)",
        sizing.effective_slots,
        sizing.requested_slots,
        sizing.budget_bytes / MIB,
        sizing.possible_cpus,
        sizing.mem_total_bytes / GIB,
    ))
}

/// One member of the scope discovery could not read. `None` when the
/// generation is *provably* gone — the ordinary end of a process, on the same
/// authority `queue_retirement` and the live-record rule already use, and
/// nothing a capture that keeps running can still observe. Loss stays loss,
/// and loud, whenever the end cannot be proven. Loud means aggregated (Task
/// 3.2): the detail is noted to `noise` scrubbed of PIDs, never printed raw.
/// Shared with `inspect --system`, which pairs the deduped record with a
/// per-pid status in its process table.
pub(crate) fn unreadable_member_skip(
    pid: u32,
    gone: bool,
    detail: &str,
    noise: &mut DiscoveryNoiseAggregator,
) -> Option<Skipped> {
    if gone {
        return None;
    }
    noise.note_unreadable(pid, detail);
    Some(Skipped {
        subject: UNREADABLE_MEMBER_SUBJECT.into(),
        reason: UNREADABLE_MEMBER_REASON.into(),
    })
}

fn manifest_object_key(manifest: &Manifest, object: u32) -> Option<(ObjectKey, &str)> {
    let object = manifest.objects.iter().find(|record| record.id == object)?;
    let provenance = &manifest.provenance_objects[plan::provenance_of(manifest, object)?];
    Some((
        ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: provenance.device_major,
                minor: provenance.device_minor,
            },
            inode: provenance.inode,
        },
        provenance.path.as_str(),
    ))
}

fn claims_covered(needed: &BTreeMap<String, usize>, available: &BTreeMap<String, usize>) -> bool {
    needed
        .iter()
        .all(|(claim, count)| available.get(claim).is_some_and(|seen| seen >= count))
}

fn fallback_requirements(
    manifest: &Manifest,
    stale: u32,
    is_module: bool,
) -> Option<Vec<SurfaceRequirement>> {
    let mut requirements = Vec::new();
    for surface in &manifest.surfaces {
        let mut all_names = BTreeMap::new();
        let mut resolved_names = BTreeMap::new();
        for function in &surface.functions {
            let affected = is_module
                || matches!(
                    function.resolution,
                    Resolution::Resolved { object, .. } if object == stale
                );
            if !affected {
                continue;
            }
            *all_names.entry(function.name.clone()).or_insert(0) += 1;
            if matches!(function.resolution, Resolution::Resolved { .. }) {
                *resolved_names.entry(function.name.clone()).or_insert(0) += 1;
            }
        }
        if all_names.is_empty() {
            continue;
        }
        let version = surface
            .version
            .map(|version| (version.major, version.minor))?;
        requirements.push(SurfaceRequirement {
            version,
            all_names,
            resolved_names,
        });
    }
    (!requirements.is_empty()).then_some(requirements)
}

fn relation_matches(proof: &CandidateFallbackProof, key: ObjectKey, path: &str) -> bool {
    key == proof.recorded_key
        && (target_paths_equal(path, &proof.object_path)
            || target_paths_equal(path, &proof.provenance_path))
}

fn raw_table_claims(
    module: &ScannedModule,
    table: &ScannedTable,
    pinned: &PinnedObjects,
    proof: &CandidateFallbackProof,
) -> TableClaims {
    let mut all_names = BTreeMap::new();
    let mut resolved_names = BTreeMap::new();
    for entry in &table.entries {
        *all_names.entry(entry.name.to_string()).or_insert(0) += 1;
        let relevant = proof.is_module
            || relation_matches(proof, entry.object, &entry.object_path)
                && pinned
                    .id_for_scanned(module, entry.object, &entry.object_path)
                    .and_then(|id| pinned.summary(id))
                    .is_some_and(|summary| summary.key == proof.recorded_key);
        if relevant
            && pinned
                .id_for_scanned(module, entry.object, &entry.object_path)
                .is_some()
        {
            *resolved_names.entry(entry.name.to_string()).or_insert(0) += 1;
        }
    }
    for name in &table.null_entries {
        *all_names.entry((*name).to_string()).or_insert(0) += 1;
    }
    for skipped in &table.unpinned {
        *all_names.entry(skipped.subject.clone()).or_insert(0) += 1;
    }
    TableClaims {
        all_names,
        resolved_names,
    }
}

fn requirement_covered(
    requirement: &SurfaceRequirement,
    table: &ScannedTable,
    claims: &TableClaims,
) -> bool {
    table.version == requirement.version
        && claims_covered(&requirement.all_names, &claims.all_names)
        && claims_covered(&requirement.resolved_names, &claims.resolved_names)
}

fn assign_table(
    surface: usize,
    candidates: &[Vec<usize>],
    seen: &mut [bool],
    owners: &mut [Option<usize>],
) -> bool {
    for &table in &candidates[surface] {
        if seen[table] {
            continue;
        }
        seen[table] = true;
        if owners[table].is_none() || assign_table(owners[table].unwrap(), candidates, seen, owners)
        {
            owners[table] = Some(surface);
            return true;
        }
    }
    false
}

fn injective_table_assignment(
    requirements: &[SurfaceRequirement],
    tables: &[ScannedTable],
    claims: &[TableClaims],
) -> Option<Vec<usize>> {
    let candidates: Vec<Vec<usize>> = requirements
        .iter()
        .map(|requirement| {
            tables
                .iter()
                .zip(claims)
                .enumerate()
                .filter_map(|(index, (table, claims))| {
                    requirement_covered(requirement, table, claims).then_some(index)
                })
                .collect()
        })
        .collect();
    if candidates.iter().any(Vec::is_empty) {
        return None;
    }
    let mut owners = vec![None; tables.len()];
    for surface in 0..requirements.len() {
        if !assign_table(
            surface,
            &candidates,
            &mut vec![false; tables.len()],
            &mut owners,
        ) {
            return None;
        }
    }
    let mut selected = vec![usize::MAX; requirements.len()];
    for (table, surface) in owners.into_iter().enumerate() {
        if let Some(surface) = surface {
            selected[surface] = table;
        }
    }
    selected
        .iter()
        .all(|table| *table != usize::MAX)
        .then_some(selected)
}

/// Locates one exact scan module and an injective table proof for every manifest
/// surface this stale object would remove. Raw paths and mapping keys only locate
/// this pending candidate; reconciliation binds it to canonical opened identities.
fn scanned_replacement(
    manifest: &Manifest,
    stale: &StaleManifestObject,
    modules: &[ScannedModule],
    pinned: &PinnedObjects,
    manifest_pins: &PinnedObjects,
) -> Option<CandidateFallbackProof> {
    let object = manifest
        .objects
        .iter()
        .find(|object| object.id == stale.object)?;
    let (recorded_key, provenance_path) = manifest_object_key(manifest, stale.object)?;
    let is_module = object.path == manifest.module_path;
    let requirements = fallback_requirements(manifest, stale.object, is_module)?;
    let module_owners: BTreeSet<_> = if is_module {
        BTreeSet::new()
    } else {
        let view = scan_view(manifest, modules, pinned, manifest_pins)?;
        if !view.agrees {
            return None;
        }
        view.modules
            .iter()
            .map(|module| (module.view, module.key))
            .collect()
    };
    let mut selected: Option<CandidateFallbackProof> = None;
    for module in modules {
        if !is_module && !module_owners.contains(&(module.view, module.key)) {
            continue;
        }
        let module_id = pinned.id_for_scanned(module, module.key, &module.path);
        let locator = CandidateFallbackProof {
            module_view: module.view,
            module_key: module.key,
            module_path: module.path.clone(),
            recorded_key,
            object_path: object.path.clone(),
            provenance_path: provenance_path.to_string(),
            is_module,
            replacement: PinnedObjectId(u32::MAX),
            tables: Vec::new(),
        };
        if is_module
            && !module_id.is_some_and(|id| {
                relation_matches(&locator, module.key, &module.path)
                    && pinned
                        .summary(id)
                        .is_some_and(|summary| summary.key == recorded_key)
            })
        {
            continue;
        }
        let claims: Vec<_> = module
            .tables
            .iter()
            .map(|table| raw_table_claims(module, table, pinned, &locator))
            .collect();
        let Some(assignment) = injective_table_assignment(&requirements, &module.tables, &claims)
        else {
            continue;
        };
        let replacement = if is_module {
            module_id?
        } else {
            let target_ids: BTreeSet<_> = assignment
                .iter()
                .flat_map(|table| &module.tables[*table].entries)
                .filter(|entry| relation_matches(&locator, entry.object, &entry.object_path))
                .filter_map(|entry| pinned.id_for_scanned(module, entry.object, &entry.object_path))
                .collect();
            if target_ids.len() != 1 {
                continue;
            }
            *target_ids.first()?
        };
        let candidate = CandidateFallbackProof {
            replacement,
            tables: assignment
                .into_iter()
                .zip(requirements.iter().cloned())
                .map(|(table, requirement)| CandidateTableProof {
                    address: module.tables[table].address,
                    requirement,
                })
                .collect(),
            ..locator
        };
        match &selected {
            Some(existing) if existing.replacement != candidate.replacement => return None,
            Some(_) => {}
            None => selected = Some(candidate),
        }
    }
    selected
}

fn bound_table_claims(
    module: &ReconciledModule,
    table: usize,
    proof: &CandidateFallbackProof,
) -> TableClaims {
    let table_record = &module.scanned.tables[table];
    let mut all_names = BTreeMap::new();
    let mut resolved_names = BTreeMap::new();
    for entry in &table_record.entries {
        *all_names.entry(entry.name.to_string()).or_insert(0) += 1;
        if proof.is_module || relation_matches(proof, entry.object, &entry.object_path) {
            *resolved_names.entry(entry.name.to_string()).or_insert(0) += 1;
        }
    }
    for name in &table_record.null_entries {
        *all_names.entry((*name).to_string()).or_insert(0) += 1;
    }
    for skipped in &table_record.unpinned {
        *all_names.entry(skipped.subject.clone()).or_insert(0) += 1;
    }
    TableClaims {
        all_names,
        resolved_names,
    }
}

fn bind_fallback_proof(
    candidate: &CandidateFallbackProof,
    modules: &[ReconciledModule],
) -> Option<(PinnedObjectId, BoundFallbackProof)> {
    let mut matching = modules.iter().filter(|module| {
        module.scanned.view == candidate.module_view
            && module.scanned.key == candidate.module_key
            && module.scanned.path == candidate.module_path
    });
    let module = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    let mut bound_tables = Vec::with_capacity(candidate.tables.len());
    let mut required_targets = BTreeMap::new();
    let mut replacement_ids = BTreeSet::new();
    for table_proof in &candidate.tables {
        let mut matching = module
            .scanned
            .tables
            .iter()
            .enumerate()
            .filter(|(_, table)| table.address == table_proof.address);
        let (table_index, table) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let claims = bound_table_claims(module, table_index, candidate);
        if !requirement_covered(&table_proof.requirement, table, &claims) {
            return None;
        }
        for (name, count) in &table_proof.requirement.resolved_names {
            let mut remaining = *count;
            for (entry, object) in table.entries.iter().zip(&module.entry_objects[table_index]) {
                if entry.name != name
                    || !candidate.is_module
                        && !relation_matches(candidate, entry.object, &entry.object_path)
                {
                    continue;
                }
                replacement_ids.insert(*object);
                *required_targets
                    .entry(RequiredTarget {
                        object: *object,
                        file_offset: entry.file_offset,
                        name: name.clone(),
                    })
                    .or_insert(0) += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
            if remaining != 0 {
                return None;
            }
        }
        bound_tables.push(BoundTableProof {
            address: table.address,
            version: table.version,
            entries: table.entries.len(),
        });
    }
    let replacement = if candidate.is_module {
        module.object
    } else {
        if replacement_ids.len() != 1 {
            return None;
        }
        *replacement_ids.first()?
    };
    Some((
        replacement,
        BoundFallbackProof {
            module: module.object,
            tables: bound_tables,
            required_targets,
        },
    ))
}

const FALLBACK_UNUSABLE_REASON: &str = "superseded by exact scan fallback";

fn filter_manifest_fallbacks(manifest: &mut Manifest, stale: &BTreeSet<u32>) -> Result<()> {
    // A getter locates code in one exact file: a stale object's getter
    // has no replacement location, so it leaves with its object (the
    // stale object's own gap names the loss).
    manifest.getters.retain(|getter| {
        !matches!(
            getter.resolution,
            Resolution::Resolved { object, .. } if stale.contains(&object)
        )
    });
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if matches!(
                function.resolution,
                Resolution::Resolved { object, .. } if stale.contains(&object)
            ) {
                function.resolution = Resolution::UnusableFile {
                    reason: FALLBACK_UNUSABLE_REASON.into(),
                    path_hex: String::new(),
                };
            }
        }
    }

    let provenance: Vec<Option<usize>> = manifest
        .objects
        .iter()
        .map(|object| plan::provenance_of(manifest, object))
        .collect();
    let mut ids = BTreeMap::new();
    let mut objects = Vec::new();
    let mut kept_provenance = BTreeSet::new();
    for (index, object) in manifest.objects.iter().enumerate() {
        if stale.contains(&object.id) {
            continue;
        }
        let new_id = u32::try_from(objects.len()).expect("manifest object cap fits u32");
        ids.insert(object.id, new_id);
        let mut object = object.clone();
        object.id = new_id;
        objects.push(object);
        if let Some(provenance) = provenance[index] {
            kept_provenance.insert(provenance);
        }
    }
    manifest.objects = objects;
    manifest.provenance_objects = std::mem::take(&mut manifest.provenance_objects)
        .into_iter()
        .enumerate()
        .filter_map(|(index, object)| kept_provenance.contains(&index).then_some(object))
        .collect();
    for surface in &mut manifest.surfaces {
        for function in &mut surface.functions {
            if let Resolution::Resolved { object, .. } = &mut function.resolution {
                *object = ids[object];
            }
        }
    }
    for getter in &mut manifest.getters {
        if let Resolution::Resolved { object, .. } = &mut getter.resolution {
            *object = ids[object];
        }
    }
    manifest.alias_groups.retain_mut(|group| {
        let Some(object) = ids.get(&group.object).copied() else {
            return false;
        };
        group.object = object;
        true
    });
    let problems = validate_structure(manifest);
    if !problems.is_empty() {
        bail!(
            "manifest became structurally invalid after stale-object fallback: {}",
            problems.join("; ")
        );
    }
    Ok(())
}

fn fallback_proof_in_plan(proof: &BoundFallbackProof, plan: &plan::AttachPlan) -> bool {
    let mut table_addresses = BTreeSet::new();
    if proof
        .tables
        .iter()
        .any(|table| !table_addresses.insert(table.address))
    {
        return false;
    }
    let mut modules = plan
        .modules
        .iter()
        .filter(|module| module.object == proof.module);
    let Some(module) = modules.next() else {
        return false;
    };
    if modules.next().is_some() {
        return false;
    }
    let mut available_tables = BTreeMap::new();
    for table in module.tables.iter().filter(|table| table.source == "scan") {
        *available_tables
            .entry((table.version, table.entries))
            .or_insert(0usize) += 1;
    }
    let mut required_tables = BTreeMap::new();
    for table in &proof.tables {
        *required_tables
            .entry((table.version, table.entries))
            .or_insert(0usize) += 1;
    }
    if required_tables.iter().any(|(table, count)| {
        available_tables
            .get(table)
            .is_none_or(|available| available < count)
    }) {
        return false;
    }
    proof.required_targets.keys().all(|required| {
        plan.slots.iter().any(|slot| {
            slot.object == required.object
                && slot.file_offset == required.file_offset
                && slot.names.iter().any(|name| name == &required.name)
                && slot.module_ids.contains(&module.id)
        })
    })
}

/// Merge the rebuilt aggregate into the cumulative retry totals, then
/// clear every noise source so live accumulation starts fresh. Shared by
/// the initial-discovery flush and the stale-view flush: both rebuild
/// first (folding base and scan-input noise into the aggregate), then
/// flush here — one site pins both.
fn flush_rebuilt_noise_to_totals(discovered: &mut Engine) {
    discovered.noise_totals.merge(&discovered.counters.noise);
    discovered.counters.noise.clear();
    discovered.base_counters.noise.clear();
    for input in discovered.scan_inputs.values_mut() {
        input.counters.noise.clear();
    }
}

fn remove_stale_views(discovered: &mut Engine, stale: &[ProcessViewId]) -> Result<usize> {
    let accepted: BTreeSet<_> = discovered.views.iter().map(ProcessView::id).collect();
    let stale: BTreeSet<_> = stale
        .iter()
        .copied()
        .filter(|view| accepted.contains(view))
        .collect();
    discovered.close_cgroup_admissions_at_removal(&stale);
    discovered.settle_leader_exits_at_removal(stale.iter().copied());
    let before = discovered.views.len();
    discovered.views.retain(|view| !stale.contains(&view.id()));
    let removed = before - discovered.views.len();
    if removed == 0 {
        bail!("lifecycle check did not identify an accepted process view");
    }
    for view in stale {
        discovered.release_view_id(view);
        discovered.scan_inputs.remove(&view);
        let skipped = Skipped {
            subject: "process view".into(),
            reason: STALE_VIEW_REASON.into(),
        };
        discovered
            .base_counters
            .noise
            .note_skip(&skipped.subject, &skipped.reason);
        attribution::note(&skipped);
        discovered.base_counters.object_skips.push(skipped);
    }
    rebuild_discovered(discovered)?;
    // Stale removals happen during attach preparation, after the initial
    // report: flush their summaries now so the operator sees them before the
    // capture starts, and live accumulation starts fresh. Merged first so
    // the report keeps their counts beside the initial breakdown.
    if crate::run::capture_diagnostics_on() {
        discovered.counters.noise.report();
    }
    flush_rebuilt_noise_to_totals(discovered);
    Ok(removed)
}

/// The operator-facing message when a named `--pid` has no retained
/// process generation at attach time: either the process is gone (it
/// exited, or the PID never named one), or it is alive but unscannable
/// and its modules stay unknown rather than absent.
fn missing_named_process_message(pid: u32) -> String {
    if crate::process::generation_gone(pid) {
        crate::process::MissingNamedProcess { pid }.to_string()
    } else {
        format!("process with PID {pid} could not be scanned; its modules are unknown, not absent")
    }
}

fn start_retained_with<S>(
    discovered: &mut Engine,
    named: bool,
    mut stale_views: impl FnMut(&[ProcessView]) -> Vec<ProcessViewId>,
    mut start: impl FnMut(&plan::AttachPlan, &PinnedObjects) -> Result<S>,
) -> Result<S> {
    if named && discovered.views.len() != 1 {
        // A named scope always carries its PID; anything else here is a
        // test fixture, which keeps the internal wording. A pid with no
        // live process fails typed, so the caller passes the one line
        // through instead of wrapping it in attach context.
        if let Scope::Pid(pid) = &discovered.scope
            && crate::process::generation_gone(*pid)
        {
            return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
        }
        let message = match &discovered.scope {
            Scope::Pid(pid) => missing_named_process_message(*pid),
            _ => "the named process generation was not retained through discovery".to_string(),
        };
        bail!("{message}");
    }
    // Before any session exists a stale view costs one plan rebuild, and each
    // pass removes at least one accepted view, so this is bounded by them.
    loop {
        let stale = stale_views(&discovered.views);
        if stale.is_empty() {
            break;
        }
        if named {
            bail!("the named process generation changed before attach");
        }
        remove_stale_views(discovered, &stale)?;
    }

    let session = start(&discovered.plan, &discovered.pinned)?;
    let stale = stale_views(&discovered.views);
    if stale.is_empty() {
        return Ok(session);
    }
    if named {
        // No event/map consumer can see this session. Dropping it first tears
        // down every just-created link before the named capture fails.
        drop(session);
        bail!("the named process generation changed while attaching");
    }
    // H-2: a multi-process capture starts once. Restarting the whole session
    // for an ambient exit during the seconds-long load and attach detached
    // every link and attached them all again, once per exit and with no bound.
    // A view that went stale meanwhile is retired live instead, like any
    // member that ends mid-capture: the startup record pass settles it — a
    // provable exit as an expected removal, anything else as a counted
    // generation loss — and its conservative replay retires every endpoint
    // only that view owned. Until then its links stay exactly the ones the
    // accepted plan names.
    let stale: BTreeSet<_> = stale.into_iter().collect();
    discovered.queue_stale_views(&stale, &mut PendingViewRetirements::new());
    Ok(session)
}

fn export_abi(kind: u8) -> Option<HookAbi> {
    match kind {
        DISCOVERY_KIND_FUNCTION_LIST_RETURN => Some(HookAbi::FunctionList),
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => Some(HookAbi::InterfaceList),
        DISCOVERY_KIND_INTERFACE_RETURN => Some(HookAbi::Interface),
        _ => None,
    }
}

/// The table version a record's carried prefix claims, when it claims
/// one. Export records carry the raw word; selection records carry the
/// probe's version class instead (their raw word fields stay zero by
/// transport contract). An unknown class supplies no version claim; its
/// observed function words still undergo fresh content validation.
fn record_prefix_version(record: &DiscoveryRecord) -> Option<(u8, u8)> {
    if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
        return match record.selection_version_class {
            DISCOVERY_VERSION_V2_40 => Some((2, 40)),
            DISCOVERY_VERSION_V3_0 => Some((3, 0)),
            DISCOVERY_VERSION_V3_1 => Some((3, 1)),
            DISCOVERY_VERSION_V3_2 => Some((3, 2)),
            _ => None,
        };
    }
    if record.pointers_attempted == 0 && record.version_major == 0 && record.version_minor == 0 {
        return None;
    }
    Some((record.version_major, record.version_minor))
}

fn interface_list_is_truncated(record: &DiscoveryRecord) -> bool {
    record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
        && record.interface_index == 0
        && record.announced_count > u32::from(DISCOVERY_INTERFACES)
}

fn name_class(class: u8) -> &'static str {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => "exact_standard",
        DISCOVERY_NAME_OTHER => "other",
        DISCOVERY_NAME_NULL => "null",
        _ => "unreadable",
    }
}

/// Outcome of heap-wrapper export lowering: an admitted module, or an
/// explicit refusal the caller publishes as live loss. Refusals degrade
/// confidence — they never claim the table is absent.
enum HeapLowerOutcome {
    Admitted(ScannedModule, bool),
    Refused(&'static str),
    Unowned(ScannedTable, bool),
}

/// Why one bounded exact-address validation failed. The selection path
/// collapses these to its historical unit loss; heap-wrapper lowering
/// publishes each as a distinct live loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExactReadRefusal {
    /// No readable mapping contains the table address.
    Unreadable,
    /// The bytes at the address are not a function table.
    Undecodable,
    /// The mappings moved, or the generation changed, under the read.
    Unstable,
    /// A decode budget ceiling stopped the validation.
    Budget,
}

/// Attributes a heap/anonymous published table to the provider that
/// returned it. The table's own mapping names no file, so ownership is
/// resolved from the factory that published it plus the exact validated
/// entries: candidates are the scanned modules in this view exporting the
/// hook symbol, and the winner must also hold entry targets — except the
/// proxy shape, where the sole factory exporter owns a table pointing
/// elsewhere. Anything ambiguous refuses: attribution is exact or absent.
fn resolve_heap_table_owner(
    hook: &str,
    view: ProcessViewId,
    entries: &[ScannedEntry],
    modules: &[ReconciledModule],
) -> Option<(ObjectKey, String)> {
    let exporters: Vec<&ScannedModule> = modules
        .iter()
        .map(|module| &module.scanned)
        .filter(|module| module.view == view && module.exports.iter().any(|name| name == hook))
        .collect();
    if exporters.is_empty() {
        return None;
    }
    let holders: Vec<&&ScannedModule> = exporters
        .iter()
        .filter(|module| entries.iter().any(|entry| entry.object == module.key))
        .collect();
    if holders.len() == 1 {
        let winner = holders[0];
        return Some((winner.key, winner.path.clone()));
    }
    if holders.is_empty() && exporters.len() == 1 {
        let winner = exporters[0];
        return Some((winner.key, winner.path.clone()));
    }
    None
}

/// An independently known exporter ABI can be used when the process executable
/// cannot be opened. Table metadata and sparse contents never select a width.
fn known_heap_table_layout(
    hook: &str,
    view: ProcessViewId,
    modules: &[ReconciledModule],
) -> Option<LinuxLayout> {
    let mut abis = BTreeSet::new();
    for module in modules.iter().map(|module| &module.scanned) {
        if module.view == view
            && module.exports.iter().any(|name| name == hook)
            && let Some(abi) = module.decoder_abi
        {
            abis.insert(abi);
        }
    }
    if let Some(abi) = abis.iter().next().filter(|_| abis.len() == 1) {
        return Some(target_layout(*abi));
    }
    None
}

/// Lowers one already-decoded export record through the same table-layout and
/// mapping authority as the memory scanner. Runtime addresses and custom hook
/// names remain private inputs to the candidate transaction.
fn lower_export_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
        return Err("selection record reached export lowering".into());
    }
    lower_publication_record(view, maps, hooks, record, budget, None)
}

/// The shared file-backed lowering behind export records and supported
/// `C_GetInterface` results (Package F): a selection record carries no
/// symbol ID — the transport binds it to a capture-local hook instead —
/// so its caller passes that hook as `gi_hook`. Selection results lower
/// exactly like list elements, except their interface stays unlinked: a
/// selection result has no list position, so none may widen into linkage.
fn lower_publication_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
    gi_hook: Option<(&str, HookAbi)>,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if !valid_discovery_record(record) {
        return Err("malformed discovery record reached export lowering".into());
    }
    let Some(expected_abi) = export_abi(record.kind) else {
        return Err("non-export discovery record reached export lowering".into());
    };
    let (_hook_name, abi) = match record.kind {
        DISCOVERY_KIND_INTERFACE_RETURN => {
            gi_hook.ok_or("selection record reached export lowering without its bound hook")?
        }
        _ => {
            if gi_hook.is_some() {
                return Err("export record reached export lowering with a selection hook".into());
            }
            let Some(resolved) = hooks.by_id(record.symbol_id) else {
                return Err("export record names an unknown private hook ID".into());
            };
            resolved
        }
    };
    if abi != expected_abi {
        return Err("export record kind disagrees with its private hook ABI".into());
    }
    if !matches!(maps.resolve(record.table_ptr), Resolved::File { permissions, inode, path: MappedPath::Usable(_), .. } if inode != 0 && permissions[0] == b'r')
    {
        return Ok(None);
    }
    match lower_heap_publication_record(view, maps, hooks, record, &[], budget, gi_hook)? {
        HeapLowerOutcome::Admitted(mut module, header_available) => {
            if record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                && record.name_class == DISCOVERY_NAME_EXACT_STANDARD
                && record.usable_n > 0
            {
                module.interfaces[0].table = Some(0);
            }
            Ok(Some((module, header_available)))
        }
        HeapLowerOutcome::Refused(_) | HeapLowerOutcome::Unowned(..) => Ok(None),
    }
}

/// Lowers a published table the file-backed prefix path could not own:
/// heap/anonymous tables (wrapper `&live->bound`, anonymous-BSS legacy)
/// and list-element records, which carry the table address but no prefix
/// by transport contract. Validates the exact returned table through the
/// same bounded exact-address reader as the selection path (maps-A
/// membership, one bounded mem read, same-decoder decode, maps-B
/// stability bracket, generation check), cross-checks a carried prefix
/// when the record has one, and attributes anonymous tables to the
/// publishing provider via the ownership contract. File-backed tables
/// keep their mapping's own owner, so a live element over a swept table
/// merges onto the scan instance instead of duplicating it.
///
/// The lowered interface stays unlinked (`table: None`): the live-return
/// flag on the table carries the publication evidence, while linkage
/// stays the sweep's own decoded triples — a live list position never
/// widens into interface linkage. Selection results lower here under
/// the same contract (their echoed index is a request class, not a
/// position at all).
fn lower_heap_publication_record(
    view: &ProcessView,
    index_a: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    modules: &[ReconciledModule],
    budget: &mut CaptureWorkBudget,
    gi_hook: Option<(&str, HookAbi)>,
) -> Result<HeapLowerOutcome, String> {
    // Mirror the file-backed path's validation: this runs only after it
    // returned None, but a record is never trusted twice — re-derive.
    if !valid_discovery_record(record) {
        return Err("malformed discovery record reached export lowering".into());
    }
    let Some(expected_abi) = export_abi(record.kind) else {
        return Err("non-export discovery record reached export lowering".into());
    };
    let (hook_name, abi) = match record.kind {
        DISCOVERY_KIND_INTERFACE_RETURN => {
            gi_hook.ok_or("selection record reached export lowering without its bound hook")?
        }
        _ => {
            if gi_hook.is_some() {
                return Err("export record reached export lowering with a selection hook".into());
            }
            let Some(resolved) = hooks.by_id(record.symbol_id) else {
                return Err("export record names an unknown private hook ID".into());
            };
            resolved
        }
    };
    if abi != expected_abi {
        return Err("export record kind disagrees with its private hook ABI".into());
    }
    if !view.still_the_same() {
        return Err("process generation changed before export lowering".into());
    }
    if let Some(reason) = budget.stopped_now() {
        return Err(reason.into());
    }
    budget.spend(1)?;

    let validated = Engine::read_process_table_layout(view, budget)
        .or_else(|refusal| {
            if refusal == ExactReadRefusal::Unreadable {
                known_heap_table_layout(hook_name, view.id(), modules).ok_or(refusal)
            } else {
                Err(refusal)
            }
        })
        .and_then(|layout| {
            Engine::read_acquired_table_bracketed(view, layout, index_a, budget, record)
                .map(|table| (layout, table))
        });
    let (layout, (mut table, bytes, header_available)) = match validated {
        Ok(validated) => validated,
        Err(refusal) => {
            return Ok(HeapLowerOutcome::Refused(match refusal {
                ExactReadRefusal::Budget => {
                    "a published table validation stopped at a decode budget ceiling"
                }
                ExactReadRefusal::Unstable => {
                    "a published table moved or the process generation changed during validation"
                }
                ExactReadRefusal::Unreadable => {
                    "a published table address was unreadable when validated"
                }
                _ => "a published table's bytes did not decode as a function table",
            }));
        }
    };

    // A carried prefix is the probe's observation; the mem read above is
    // the validator's. Both name the same table, or the table changed
    // under us — refuse, never blend.
    let usable = usize::from(record.usable_n);
    if usable > 0 {
        let mut matches = true;
        for (ordinal, expected) in record.pointers.iter().take(usable).enumerate() {
            match read_function_pointer(&bytes, layout, ordinal) {
                Ok(actual) if actual == *expected => {}
                _ => {
                    matches = false;
                    break;
                }
            }
        }
        if !matches {
            return Ok(HeapLowerOutcome::Refused(
                "a published table changed between the probe capture and validation",
            ));
        }
    }

    // Ownership: a file-backed table names its own file; an anonymous one
    // is attributed to its publishing provider — exact or absent.
    let file_owner = match index_a.resolve(record.table_ptr) {
        Resolved::File {
            path: MappedPath::Usable(path),
            device,
            inode,
            file_offset,
            ..
        } if inode != 0 => Some((
            ObjectKey { device, inode },
            path.display().to_string(),
            file_offset,
        )),
        _ => None,
    };
    let (key, path) = match file_owner {
        Some((key, path, file_offset)) => {
            table.file_offset = Some(file_offset);
            (key, path)
        }
        None => {
            table.file_offset = None;
            match resolve_heap_table_owner(hook_name, view.id(), &table.entries, modules) {
                Some(owner) => owner,
                None => {
                    return Ok(HeapLowerOutcome::Unowned(table, header_available));
                }
            }
        }
    };

    if matches!(
        record.kind,
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN
    ) && !budget.admit_interface()
    {
        return Ok(HeapLowerOutcome::Refused(
            "the interface-record ceiling refused a published list element",
        ));
    }

    let module = publication_module(view, record, hook_name, key, path, table);
    if !view.still_the_same() {
        return Err("process generation changed during export lowering".into());
    }
    Ok(HeapLowerOutcome::Admitted(module, header_available))
}

fn publication_module(
    view: &ProcessView,
    record: &DiscoveryRecord,
    hook_name: &str,
    key: ObjectKey,
    path: String,
    mut table: ScannedTable,
) -> ScannedModule {
    // The return is an observation fact even when an opaque interface does
    // not prove a standard ordinal layout. Naming is scored separately.
    table.live_return = true;
    table.manifest_supported = false;
    let interfaces = match record.kind {
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN => {
            vec![ScannedInterface {
                index: if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
                    0
                } else {
                    usize::from(record.interface_index)
                },
                name_class: name_class(record.name_class),
                name_lossy: None,
                name_private: None,
                flags: record.interface_flags,
                // Opaque source context limits naming without conferring
                // standard linkage or a selection enumeration position.
                table: (record.name_class != DISCOVERY_NAME_EXACT_STANDARD).then_some(0),
            }]
        }
        _ => Vec::new(),
    };
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path,
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![hook_name.to_string()],
        tables: vec![table],
        interfaces,
    }
}

/// Whether `module` has no counterpart among already-retained modules:
/// the same (view, mount namespace, object key, path, pre-copy-up mark)
/// match `merge_scanned_module` unions on, ignoring decoder ABI (an
/// ABI-mismatched twin keeps its raw pins; binding drops whichever twin it
/// cannot use). A pre-copy-up module never unions with the plain module
/// for the same key: they are different files under one maps identity.
/// The retention tests keep this predicate in sync with that union.
fn is_newly_observed_module(retained: &[ScannedModule], module: &ScannedModule) -> bool {
    !retained.iter().any(|known| {
        known.view == module.view
            && known.mount_namespace == module.mount_namespace
            && known.key == module.key
            && known.path == module.path
            && known.pre_copy_up == module.pre_copy_up
    })
}

fn is_still_observed_module(found: &[ScannedModule], module: &ScannedModule) -> bool {
    found.iter().any(|current| {
        current.view == module.view
            && current.mount_namespace == module.mount_namespace
            && current.key == module.key
            && current.path == module.path
            && current.pre_copy_up == module.pre_copy_up
    })
}

/// Whether every retained object `module` names — its own file and
/// every table-entry target — still matches its pin. An object with
/// no retained identity has nothing to disprove and passes: only an
/// observed change refuses, never missing evidence.
fn scanned_module_objects_unchanged(pinned: &PinnedObjects, module: &ScannedModule) -> bool {
    let own = (module.key, module.path.as_str());
    let entries = module
        .tables
        .iter()
        .flat_map(|table| &table.entries)
        .map(|entry| (entry.object, entry.object_path.as_str()));
    std::iter::once(own).chain(entries).all(|(key, path)| {
        pinned
            .id_for_scanned(module, key, path)
            .is_none_or(|id| pinned.object_unchanged(id) == Ok(true))
    })
}

/// Whether two inventory scan rounds produced identical candidate
/// inputs: same views in the same order, equal scanned modules, and pin
/// sets with identical identity content (scan-local pin ids aside).
fn refreshed_scans_equal(
    first: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
    second: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
) -> bool {
    first.len() == second.len()
        && first.iter().zip(second).all(
            |(
                (first_view, first_modules, first_pins),
                (second_view, second_modules, second_pins),
            )| {
                first_view == second_view
                    && first_modules == second_modules
                    && first_pins.same_pin_content(second_pins)
            },
        )
}

/// Speculative tables kept per module by `merge_scanned_module`. A
/// provider file holds a legacy function list plus a handful of
/// versioned interface tables (single digits); 64 is far above any
/// legitimate surface while bounding run-long union growth (the
/// run-learned store already caps modules, not tables per module).
/// Past it, fresh heuristic tables drop and count instead of appending;
/// live-returned tables are proof (an observed export return), never
/// speculation, so they admit past this cap — up to
/// `MAX_LIVE_TABLES_PER_MODULE` live tables per module, past which
/// fresh live tables drop counted with live loss (never silent).
const MAX_MERGED_TABLES_PER_MODULE: usize = 64;

/// Live-returned tables kept per module by `merge_scanned_module`,
/// the proof allowance beside the speculative cap above. Realistic
/// runs carry ~1 live table per module (the observed export return);
/// 64 mirrors the speculative cap so no realistic run ever touches
/// it, while a provider returning a fresh heap table per call (or an
/// ASLR-churned address per observation, which dedup never folds)
/// still stays bounded: 64 live tables of ~10 KiB each worst case
/// per module, with counted, named overflow past it.
const MAX_LIVE_TABLES_PER_MODULE: usize = 64;

/// Named overflow for live tables dropped past
/// `MAX_LIVE_TABLES_PER_MODULE`: the capture reads PARTIAL with this
/// gap instead of silently losing the observed return's calls.
const MERGE_LIVE_OVERFLOW_SUBJECT: &str = "live table merge";

/// The overflow reason, built from the live allowance so a future
/// ceiling change cannot lie in output.
fn merge_live_overflow_reason() -> String {
    merge_live_overflow_reason_for(MAX_LIVE_TABLES_PER_MODULE)
}

/// The overflow reason for an explicit allowance: the production
/// caller passes `MAX_LIVE_TABLES_PER_MODULE`; tests pass other
/// values to prove the number is rendered, not a literal.
fn merge_live_overflow_reason_for(limit: usize) -> String {
    format!(
        "a live-returned table past the {limit}-live-tables per-module allowance was dropped; its calls are not counted"
    )
}

/// Same-table re-decode across scans: two static instances with the
/// same file offset (the table's identity — runtime addresses are
/// generation-local and never identify a table across remaps), same
/// version, walk and decoded content. A re-decode unions with the
/// retained instance (the fresher scan's address wins); only genuinely
/// new tables (a new offset, new content, or an unprovable offset)
/// stay rivals. Live instances never match here — a live observation
/// twins with (not into) a static instance at another address, as
/// before. Without this, a re-decode through changed map entries
/// twins one static table, defeats the exactly-one-static-table legs,
/// drops every descriptor, and churns the capture through a replace +
/// async-retire coverage hole (Mode-B single-row loss).
fn same_table_redecode(known: &ScannedTable, incoming: &ScannedTable) -> bool {
    !known.live_return
        && !incoming.live_return
        && known.file_offset.is_some()
        && known.file_offset == incoming.file_offset
        && known.version == incoming.version
        && known.walk == incoming.walk
        && known.entries == incoming.entries
        && known.null_entries == incoming.null_entries
        && known.unpinned == incoming.unpinned
}

/// Unlink the selected associations bound to `index`, coalescing each
/// invalidated record with an equivalent unlinked record under the same
/// dedup key the merge interns by (`index`, `name_class`, `flags`,
/// `table`): repeated remaps keep one history row per distinct metadata,
/// never one per remap (spec §6). Names merge into the survivor. Both
/// unlink arms (remap rewrite, typed-live opaque yield) share this one
/// helper so neither can accumulate duplicates behind the other.
fn unlink_table_interfaces(
    interfaces: &mut Vec<ScannedInterface>,
    index: usize,
    selected: impl Fn(&ScannedInterface) -> bool,
) {
    let mut doomed = Vec::new();
    for (position, interface) in interfaces.iter().enumerate() {
        if interface.table == Some(index) && selected(interface) {
            doomed.push(position);
        }
    }
    for position in doomed.into_iter().rev() {
        let unlinked = ScannedInterface {
            table: None,
            ..interfaces[position].clone()
        };
        let survivor = interfaces.iter().enumerate().position(|(kept, known)| {
            kept != position
                && known.index == unlinked.index
                && known.name_class == unlinked.name_class
                && known.flags == unlinked.flags
                && known.table.is_none()
        });
        if let Some(kept) = survivor {
            let known = &mut interfaces[kept];
            if known.name_lossy.is_none() {
                known.name_lossy.clone_from(&unlinked.name_lossy);
            }
            if known.name_private.is_none() {
                known.name_private.clone_from(&unlinked.name_private);
            }
            interfaces.remove(position);
        } else {
            interfaces[position].table = None;
        }
    }
}

/// Whether one live table preserves everything a carrier table still
/// supplies: the same stable table identity (file offset), same
/// version and walk, at least the carrier's live-return, manifest
/// and extension-impossible evidence, and every entry, NULL hole and
/// unpinned record. Entry comparison is by stable file offsets
/// (never generation-local addresses). Index order never
/// participates: a legitimate table reorder still covers, since
/// coverage is by content — but identical content at a different
/// offset is a different table (retiring on it would drop the
/// carrier's table evidence and re-attribute its interface), and a
/// table whose offset is unavailable on exactly one side fails
/// closed. Two unattributable identical tables cover: their
/// publication is observably equivalent.
fn live_table_covers_carrier_table(candidate: &ScannedTable, table: &ScannedTable) -> bool {
    candidate.version == table.version
        && candidate.walk == table.walk
        && (!table.live_return || candidate.live_return)
        && (!table.manifest_supported || candidate.manifest_supported)
        && (!table.extension_impossible || candidate.extension_impossible)
        && candidate.file_offset == table.file_offset
        && table
            .entries
            .iter()
            .all(|entry| candidate.entries.contains(entry))
        && table
            .null_entries
            .iter()
            .all(|hole| candidate.null_entries.contains(hole))
        && table
            .unpinned
            .iter()
            .all(|record| candidate.unpinned.contains(record))
}

/// Whether these live rows for one pinned object preserve everything a
/// riding carrier still supplies: every export, every table entry and
/// NULL hole, and every interface, with at least the carrier's
/// live-return, manifest and extension-impossible evidence per table.
/// Identity alone never
/// retires a carrier —
/// an exports-only or truncated rescan of the same file must not drop
/// the probes only the carrier decodes. Entry comparison is by stable
/// file offsets (never generation-local addresses). Interface links are
/// row-local indices, so coverage resolves each linked interface
/// against its owning row's table: a carrier interface linked to table
/// A is covered only by a live interface with the same index, name,
/// flags and private name whose own linked table covers A (same
/// stable offset and at least A's evidence — identical content at a
/// different offset is a different table). A live interface linked
/// to a different table never covers: retiring on a redirected link
/// would drop the carrier's only witness for A while both tables'
/// raw entry sets remain. A dangling carrier link (or a live link
/// that dangles) fails closed and keeps the carrier.
fn carrier_covered_by_live(carrier: &ScannedModule, live: &[&ScannedModule]) -> bool {
    if !carrier
        .exports
        .iter()
        .all(|export| live.iter().any(|module| module.exports.contains(export)))
    {
        return false;
    }
    if !carrier.interfaces.iter().all(|interface| {
        let carrier_table = match interface.table {
            None => None,
            Some(index) => match carrier.tables.get(index) {
                Some(table) => Some(table),
                // A dangling carrier link names no table: nothing covers it.
                None => return false,
            },
        };
        live.iter().any(|module| {
            module.interfaces.iter().any(|candidate| {
                if candidate.index != interface.index
                    || candidate.name_class != interface.name_class
                    || candidate.flags != interface.flags
                    || candidate.name_private != interface.name_private
                {
                    return false;
                }
                match (carrier_table, candidate.table) {
                    // An unlinked carrier interface needs presence only.
                    (None, _) => true,
                    // A linked carrier interface needs a linked cover.
                    (Some(_), None) => false,
                    (Some(wanted), Some(index)) => match module.tables.get(index) {
                        Some(candidate_table) => {
                            live_table_covers_carrier_table(candidate_table, wanted)
                        }
                        // A dangling live link covers nothing.
                        None => false,
                    },
                }
            })
        })
    }) {
        return false;
    }
    carrier.tables.iter().all(|table| {
        live.iter()
            .flat_map(|module| &module.tables)
            .any(|candidate| live_table_covers_carrier_table(candidate, table))
    })
}

fn usable_path(maps: &MapIndex<'_>, mapping: &MapEntry) -> Option<PathBuf> {
    match maps.resolve(mapping.start) {
        Resolved::File {
            path: MappedPath::Usable(path),
            inode,
            ..
        } if inode != 0 => Some(path),
        _ => None,
    }
}

#[cfg(test)]
fn exact_executable_mapping<'a>(
    maps: &MapIndex<'a>,
    identity: ObjectKey,
) -> Option<(&'a MapEntry, PathBuf)> {
    maps.entries()
        .iter()
        .filter(|mapping| mapping.permissions[2] == b'x' && ObjectKey::of(mapping) == identity)
        .find_map(|mapping| usable_path(maps, mapping).map(|path| (mapping, path)))
}

#[cfg(test)]
const ELF_HEADER_BYTES: usize = 64;
#[cfg(test)]
const ELF_PROGRAM_HEADER_BYTES: usize = 56;
const MAX_PROGRAM_HEADER_TABLE_BYTES: usize = 64 * 1024;
const MAX_INTERPRETER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileSnapshot {
    device: u64,
    inode: u64,
    size: u64,
    ctime: i64,
    ctime_ns: i64,
}

impl FileSnapshot {
    fn read(file: &std::fs::File) -> std::result::Result<Self, String> {
        let metadata = file
            .metadata()
            .map_err(|error| format!("cannot stat retained executable: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err("retained executable is not a regular file".into());
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            ctime: metadata.ctime(),
            ctime_ns: metadata.ctime_nsec(),
        })
    }
}

fn read_exact_at(
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
) -> std::result::Result<(), String> {
    let mut done = 0usize;
    while done < bytes.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| "bounded ELF read offset overflowed".to_string())?;
        let read = file
            .read_at(&mut bytes[done..], at)
            .map_err(|error| format!("bounded ELF pread failed: {error}"))?;
        if read == 0 {
            return Err("bounded ELF pread ended before the requested bytes".into());
        }
        done += read;
    }
    Ok(())
}

fn little_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("a two-byte ELF field"))
}

fn little_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("a four-byte ELF field"))
}

fn little_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("an eight-byte ELF field"))
}

fn read_bounded_interpreter(
    file: &std::fs::File,
    size: u64,
) -> std::result::Result<(Option<PathBuf>, ElfAbi), String> {
    let mut ident = [0u8; 16];
    read_exact_at(file, &mut ident, 0)?;
    let (abi, header_bytes, program_bytes, machine) = match ident[4] {
        1 => (ElfAbi::Ilp32, 52, 32, 3),
        2 => (ElfAbi::Lp64, 64, 56, 62),
        _ => return Err("retained executable has an unsupported ELF class".into()),
    };
    let mut header = vec![0u8; header_bytes];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[5] != 1
        || header[6] != 1
        || !matches!(little_u16(&header[16..18]), 2 | 3)
        || little_u16(&header[18..20]) != machine
        || little_u32(&header[20..24]) != 1
    {
        return Err("retained executable is not a supported conventional x86 ELF".into());
    }
    let (table_offset, ehsize_at, phentsize_at, phnum_at) = match abi {
        ElfAbi::Lp64 => (little_u64(&header[32..40]), 52, 54, 56),
        ElfAbi::Ilp32 => (u64::from(little_u32(&header[28..32])), 40, 42, 44),
    };
    if little_u16(&header[ehsize_at..ehsize_at + 2]) as usize != header_bytes
        || little_u16(&header[phentsize_at..phentsize_at + 2]) as usize != program_bytes
    {
        return Err("retained executable has a noncanonical program-header layout".into());
    }
    let count = little_u16(&header[phnum_at..phnum_at + 2]);
    if count == 0 || count == 0xffff {
        return Err("retained executable has no bounded ordinary program-header table".into());
    }
    let table_len = usize::from(count)
        .checked_mul(program_bytes)
        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES)
        .ok_or_else(|| "retained executable program-header table is too large".to_string())?;
    table_offset
        .checked_add(table_len as u64)
        .filter(|end| *end <= size)
        .ok_or_else(|| "retained executable program-header table is out of bounds".to_string())?;
    let mut table = vec![0u8; table_len];
    read_exact_at(file, &mut table, table_offset)?;

    let mut interpreter = None;
    for program in table.chunks_exact(program_bytes) {
        if little_u32(&program[..4]) != 3 {
            continue;
        }
        if interpreter.is_some() {
            return Err("retained executable has more than one PT_INTERP".into());
        }
        let (offset, length) = match abi {
            ElfAbi::Lp64 => (
                little_u64(&program[8..16]),
                little_u64(&program[32..40])
                    .try_into()
                    .map_err(|_| "PT_INTERP length does not fit usize".to_string())?,
            ),
            ElfAbi::Ilp32 => (
                u64::from(little_u32(&program[4..8])),
                little_u32(&program[16..20]) as usize,
            ),
        };
        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {
            return Err("PT_INTERP length is outside the bounded range".into());
        }
        offset
            .checked_add(length as u64)
            .filter(|end| *end <= size)
            .ok_or_else(|| "PT_INTERP range is out of bounds".to_string())?;
        let mut bytes = vec![0u8; length];
        read_exact_at(file, &mut bytes, offset)?;
        let Some(path) = bytes.strip_suffix(&[0]) else {
            return Err("PT_INTERP is not terminated by one trailing NUL".into());
        };
        if path.is_empty() || path.contains(&0) || path[0] != b'/' {
            return Err("PT_INTERP is not one nonempty absolute path".into());
        }
        interpreter = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
    }
    Ok((interpreter, abi))
}

fn loader_state_address(snapshot: &ElfSnapshot) -> std::result::Result<Option<u64>, String> {
    let offset = match snapshot.abi() {
        ElfAbi::Lp64 => 24,
        ElfAbi::Ilp32 => 12,
    };
    snapshot
        .defined_symbol_virtual_address("_r_debug", offset + 4)?
        .map(|address| {
            address
                .checked_add(offset as u64)
                .ok_or_else(|| "loader r_state address overflows u64".to_string())
        })
        .transpose()
}

/// One dynamic loader file's arming facts: reused from an earlier completed
/// arm when the opened file still has the same `st_dev` and pin, otherwise
/// read from the file under the capture budget exactly as before. Returns the
/// key alongside freshly read facts whose pin held across the read, so the
/// caller can retain them once its arm commits; a reuse returns `None`.
fn loader_elf_facts(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(LoaderElfFacts, Option<LoaderFactsKey>), String> {
    let key = LoaderFactsKey {
        device: file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?
            .dev(),
        pin: pin_of(file)?,
    };
    // Nothing is read for this hit, but the file may have changed since the
    // key was taken; only the still-unchanged file may reuse the facts.
    if let Some(facts) = budget
        .loader_elf_facts_for(&key)
        .filter(|_| pin_of(file).is_ok_and(|after| after == key.pin))
    {
        return Ok((facts, None));
    }
    let snapshot = read_elf_snapshot(file, budget)?;
    let facts = LoaderElfFacts {
        abi: snapshot.abi(),
        hook: snapshot
            .defined_symbol("_dl_debug_state")
            .map(|hook| hook.filter(|hook| snapshot.is_executable_offset(hook.file_offset))),
        state_address: loader_state_address(&snapshot),
    };
    let stable = pin_of(file).is_ok_and(|after| after == key.pin);
    Ok((facts, stable.then_some(key)))
}

const NO_EXECUTABLE_MAPPING_REASON: &str = "retained executable has no usable executable mapping";
const NO_LOADER_MAPPING_REASON: &str = "PT_INTERP has no usable executable loader mapping";

fn executable_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    let mut mappings = Vec::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            mappings.push((mapping.clone(), path));
        }
    }
    if mappings.is_empty() {
        return Err(NO_EXECUTABLE_MAPPING_REASON.into());
    }
    Ok(mappings)
}

fn loader_map_snapshot(
    maps: &MapIndex<'_>,
    identity: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    let mut by_path: BTreeMap<PathBuf, Vec<MapEntry>> = BTreeMap::new();
    for mapping in maps.entries() {
        budget.spend(1)?;
        if mapping.permissions[2] != b'x' || ObjectKey::of(mapping) != identity {
            continue;
        }
        budget.spend(1)?;
        if let Some(path) = usable_path(maps, mapping) {
            by_path.entry(path).or_default().push(mapping.clone());
        }
    }
    let mut by_path = by_path.into_iter();
    let Some(loader) = by_path.next() else {
        return Err(NO_LOADER_MAPPING_REASON.into());
    };
    if by_path.next().is_some() {
        return Err("PT_INTERP mapping identity has more than one usable path".into());
    }
    Ok(loader)
}

/// The executable snapshot for one retained fd: on pre-6.8 kernels an
/// overlayfs fd's own key finds no mapping (maps prints the backing device),
/// so retry once on the key the kernel renders for this exact fd. Any other
/// error — budget, ambiguity — keeps today's outcome unchanged.
fn executable_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<Vec<(MapEntry, PathBuf)>, String> {
    match executable_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_EXECUTABLE_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => executable_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}

/// The loader snapshot for one retained fd: the same overlay fallback as
/// [`executable_snapshot_for_fd`].
fn loader_snapshot_for_fd(
    maps: &MapIndex<'_>,
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> std::result::Result<(PathBuf, Vec<MapEntry>), String> {
    match loader_map_snapshot(maps, fd_key, budget) {
        Err(error) if error == NO_LOADER_MAPPING_REASON => {
            match self_mapped_fallback_key(file, fd_key, budget, probe) {
                Some(probed) => loader_map_snapshot(maps, probed, budget),
                None => Err(error),
            }
        }
        outcome => outcome,
    }
}

/// Whether a pinned loader key agrees with a freshly opened locator key
/// across the pre-6.8 overlayfs maps-identity split. The pre-exec pin
/// carries the kernel maps identity on overlayfs while the locator key
/// comes from the opened fd, so a plain comparison refuses the same
/// loader on split kernels. Equal keys accept without consulting the
/// probe; a split accepts only when the kernel renders this exact fd at
/// the pinned maps key, and anything else — including a probe that
/// cannot decide — refuses.
fn loader_pin_matches_locator(
    pin_key: ObjectKey,
    locator_key: ObjectKey,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    opened_file_matches_maps(file, locator_key, pin_key, budget, probe)
}

/// The authority re-proof's reading of one self-mapping probe answer: the
/// probed rendering matches the retained pin, it provably does not, or the
/// probe could not decide. Pure mapping (unit-tested), so the
/// `pin_key`/`loader_key` roles cannot drift from the shared bool API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeSplit {
    Match,
    Mismatch,
    Unknown,
}

/// Map one detailed probe answer against the retained pin key. A split
/// rendering matches only the pin key itself (the bool API's
/// `probed == maps_key`); an agreeing rendering mismatches here because
/// the caller only consults the probe when the keys already differ (the
/// bool API's `false`); an inconclusive probe is unknown, never a
/// mismatch.
fn resolve_probe_split(pin_key: ObjectKey, fallback: SelfMappedFallback) -> ProbeSplit {
    match fallback {
        SelfMappedFallback::Split(probed) if probed == pin_key => ProbeSplit::Match,
        SelfMappedFallback::Split(_) | SelfMappedFallback::Agrees => ProbeSplit::Mismatch,
        SelfMappedFallback::Inconclusive => ProbeSplit::Unknown,
    }
}

fn unique_mapping_for_offset(
    mappings: &[MapEntry],
    offset: u64,
) -> std::result::Result<MapEntry, String> {
    let mut matches = mappings.iter().filter(|mapping| {
        let len = mapping.end.saturating_sub(mapping.start);
        (mapping.file_offset..mapping.file_offset.saturating_add(len)).contains(&offset)
    });
    let Some(mapping) = matches.next() else {
        return Err("offset does not resolve inside an exact executable mapping".into());
    };
    if matches.next().is_some() {
        return Err("offset resolves inside more than one exact executable mapping".into());
    }
    Ok(mapping.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoaderAuthority {
    executable_file: FileSnapshot,
    executable_key: ObjectKey,
    executable_maps: Vec<(MapEntry, PathBuf)>,
    executable_abi: ElfAbi,
    interpreter: PathBuf,
    interpreter_file: FileSnapshot,
    loader_key: ObjectKey,
    loader_path: PathBuf,
    loader_maps: Vec<MapEntry>,
}

struct LoaderLocator {
    authority: LoaderAuthority,
    maps: Vec<MapEntry>,
}

/// Mutation-input completeness: every freshly reconciled module
/// and every attach-bound delta slot (new/replace; retire detaches
/// by index and needs no pin) resolves to an exact pin.
/// Committed-plan staleness is not checked here: pinless plan rows
/// degrade at merge with named gaps instead of refusing the
/// candidate. Callers that mutate identity itself keep the strict
/// check below.
pub(crate) fn candidate_mutation_inputs_are_complete(
    modules: &[ReconciledModule],
    delta: &plan::AttachDelta,
    pinned: &PinnedObjects,
) -> bool {
    modules
        .iter()
        .all(|module| pinned.summary(module.object).is_some())
        && delta
            .new
            .iter()
            .chain(delta.replace.iter())
            .all(|slot| pinned.summary(slot.object).is_some())
}

/// Whether `key` is still raw-owned by a live view: omission gaps
/// file unless every owner is proven-exited or dropped. Pin loss keeps
/// the raw view link, so a live view's unattributed rows file; view
/// retirement drops it, so a dead view's rows retire silently. An
/// object with no recorded owner at all files while any view is
/// alive (fail closed: an unknown owner may be live), and stays
/// silent only when no live view exists — then no live owner can.
fn omitted_key_has_live_owner(
    views: &[ProcessView],
    pinned: &PinnedObjects,
    exited_views: &BTreeSet<ProcessViewId>,
    key: &ObjectKey,
) -> bool {
    let owners = pinned.raw_owner_views(key);
    if owners.is_empty() {
        return views.iter().any(|view| !exited_views.contains(&view.id()));
    }
    owners
        .iter()
        .any(|owner| !exited_views.contains(owner) && views.iter().any(|view| view.id() == *owner))
}

pub(crate) fn candidate_identity_is_complete(
    plan: &plan::AttachPlan,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
) -> bool {
    modules
        .iter()
        .all(|module| pinned.summary(module.object).is_some())
        && plan
            .modules
            .iter()
            .all(|module| pinned.summary(module.object).is_some())
        && plan
            .slots
            .iter()
            .all(|slot| !plan.is_active(slot.index) || pinned.summary(slot.object).is_some())
}

fn candidate_admission(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    candidate_views: &BTreeSet<ProcessViewId>,
    loader_registry: &LoaderRegistry,
    candidate_pins: &PinnedObjects,
    committed_pins: &PinnedObjects,
    targets_ok: bool,
) -> CandidateAdmission {
    CandidateAdmission {
        stale_views: stale_process_views(views, extra_views, candidate_views),
        missing_contexts: loader_registry.contexts_missing_from(candidate_pins),
        targets_ok,
        newly_rejected_keys: candidate_pins.newly_rejected_keys(committed_pins),
    }
}

/// Shared counter bank refusal core: the endpoint-ceiling budget
/// refusal renders in plain words with its counts; every other
/// publication keeps the token plus the failing check when the refusal
/// named one. Unnamed refusals keep their exact historical token text.
/// Staging and growth share this arm so the two paths cannot diverge.
fn counter_bank_refusal_core_text(publication: &BankPublication, check: Option<&str>) -> String {
    if let BankPublication::Refused(BankRefusal::BudgetExhausted {
        resource,
        needed,
        available,
    }) = publication
        && *resource == COUNTER_ENDPOINT_CEILING_RESOURCE
    {
        let text = format!("{needed} endpoints exceed the {available} counter ceiling");
        return match check {
            Some(check) => format!("{text} ({check})"),
            None => text,
        };
    }
    match check {
        Some(check) => format!("{publication:?} ({check})"),
        None => format!("{publication:?}"),
    }
}

/// Finite counter staging refusal text: the shared refusal core behind
/// the staging prefix.
pub(crate) fn counter_staging_refusal_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    format!(
        "counter bank staging refused: {}",
        counter_bank_refusal_core_text(publication, check)
    )
}

/// Finite counter growth refusal text: the shared refusal core.
pub(crate) fn counter_growth_refusal_text(
    publication: &BankPublication,
    check: Option<&str>,
) -> String {
    counter_bank_refusal_core_text(publication, check)
}

/// Maps a counter staging outcome onto the attach result shape: published
/// extents complete, refusals fail carrying their token. A plan with no
/// fresh tail is a no-op.
fn counter_growth_attach_outcome(
    session: &mut dyn EngineSession,
    plan: &mut plan::AttachPlan,
    objects: &PinnedObjects,
    reserve: &SemanticResourceReserver,
) -> Result<TargetAttachResult> {
    if plan.counter_consumed_end() as usize == plan.slots.len() {
        return Ok((Vec::new(), Vec::new()));
    }
    match session.stage_counter_growth(plan, objects, reserve) {
        BankPublication::Published { extent, .. } => {
            let stamped = crate::attach::monotonic_ns();
            Ok((
                Vec::new(),
                (extent.first..extent.end)
                    .map(|index| (index, stamped))
                    .collect(),
            ))
        }
        publication => Err(anyhow!(
            "{}",
            counter_growth_refusal_text(&publication, session.last_counter_stage_check())
        )),
    }
}

fn block_unperformed_static(
    candidate_plan: &mut plan::AttachPlan,
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
    outcome: &mut ApplyOutcome,
) {
    for slot in delta.new.iter().chain(&delta.replace) {
        outcome.static_failures.extend(
            slot.module_ids
                .iter()
                .filter_map(|module| owners.get(module).cloned()),
        );
        candidate_plan.deactivate(slot.index);
    }
    // A failed replacement must not revive its old descriptor or reuse
    // its cookie: replacements leave no revival memory behind. Blocked
    // additions keep theirs (withdrawn with the tail, or revived on the
    // retry once the engine clears them again).
    for slot in &delta.replace {
        candidate_plan.forget_retired_key(slot.index);
    }
}

fn lose_unperformed_dynamic_work(timings: &mut CausalTimings, work: &[DynamicExportWork]) {
    for work in work {
        if !work.already_attached
            && let Some(module) = &work.module
        {
            timings.lose(module);
        }
    }
}

fn delta_timing_keys(
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> BTreeSet<PinnedTimingKey> {
    delta
        .new
        .iter()
        .chain(&delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

fn slot_timing_keys(
    slot: &plan::Slot,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> Vec<PinnedTimingKey> {
    slot.module_ids
        .iter()
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

fn candidate_timing_keys(
    candidate: &LiveCandidate,
    scanned: &[ScannedModule],
) -> BTreeSet<PinnedTimingKey> {
    scanned
        .iter()
        .filter_map(|module| {
            candidate
                .pinned
                .id_for_scanned(module, module.key, &module.path)
        })
        .filter_map(|object| candidate.pinned.owned_timing_key(object))
        .collect()
}

fn candidate_timing_owners(candidate: &LiveCandidate) -> BTreeMap<plan::ModuleId, PinnedTimingKey> {
    candidate
        .plan
        .modules
        .iter()
        .filter_map(|module| {
            candidate
                .pinned
                .owned_timing_key(module.object)
                .map(|key| (module.id, key))
        })
        .collect()
}

#[cfg(test)]
fn candidate_sources_without_view(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    view: ProcessViewId,
) -> (PinnedObjects, Vec<ScannedModule>) {
    let pinned = pinned.clone().without_view(view);
    let modules = modules
        .iter()
        .filter(|module| module.scanned.view != view)
        .map(|module| module.scanned.clone())
        .collect();
    (pinned, modules)
}

fn commit_cleaned_candidate_identity(
    candidate: &mut LiveCandidate,
    pinned: PinnedObjects,
    modules: Vec<ReconciledModule>,
    stale_views: &BTreeSet<ProcessViewId>,
) {
    candidate.pinned = pinned;
    candidate.modules = modules;
    // No release_view_id here: candidate.views is scratch; the live views stay retained by the engine.
    candidate.views.retain(|view| !stale_views.contains(view));
    let module_objects: BTreeSet<_> = candidate
        .plan
        .modules
        .iter()
        .map(|module| module.object)
        .collect();
    candidate.corroboration.retain(|(objects, _)| {
        !objects.is_empty()
            && objects.iter().all(|object| {
                module_objects.contains(object) && candidate.pinned.summary(*object).is_some()
            })
    });
    candidate.manifest_fallbacks.retain(|fallback| {
        candidate.pinned.summary(fallback.replacement).is_some()
            && fallback_proof_in_plan(&fallback.proof, &candidate.plan)
    });
}

fn completed_retirement_intent(
    removed: &BTreeSet<ProcessViewId>,
    context_views: &BTreeSet<ProcessViewId>,
    failed: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    removed
        .union(context_views)
        .filter(|view| !failed.contains(view))
        .copied()
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum GenerationMutation<T> {
    PrecheckFailed,
    Committed(T),
    PostcheckFailed(T),
}

#[derive(Debug)]
enum OwnedPrearmAttachDisposition {
    Attached,
    Unavailable {
        reason: String,
    },
    Lifecycle {
        producer_exists: bool,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnedLoaderPrearmOutcome {
    Armed,
    Unavailable,
}

fn classify_owned_prearm_attach(
    attach: GenerationMutation<std::result::Result<bool, DynamicLoaderAttachFailure>>,
) -> OwnedPrearmAttachDisposition {
    match attach {
        GenerationMutation::Committed(Ok(true)) => OwnedPrearmAttachDisposition::Attached,
        GenerationMutation::Committed(Err(DynamicLoaderAttachFailure::KernelUnavailable(
            error,
        ))) => OwnedPrearmAttachDisposition::Unavailable {
            reason: format!("{error:#}"),
        },
        GenerationMutation::Committed(Err(error)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: format!("dynamic loader attachment invariant failed: {error}"),
        },
        GenerationMutation::PrecheckFailed => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: "the owned executable provenance changed before loader attachment".into(),
        },
        GenerationMutation::PostcheckFailed(Err(error)) => {
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists: false,
                reason: format!(
                    "the owned executable provenance changed around failed loader attachment: {error}"
                ),
            }
        }
        GenerationMutation::Committed(Ok(false)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the pre-arm loader context unexpectedly reused an existing producer".into(),
        },
        GenerationMutation::PostcheckFailed(Ok(_)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the owned executable provenance changed around loader attachment".into(),
        },
    }
}

#[derive(Debug)]
enum LoaderArmFailure {
    Ordinary(anyhow::Error),
    Invariant(anyhow::Error),
    /// The view was never an arming candidate: no executable (exe readlink
    /// ENOENT) or a static executable (locator None). Silent `Ok(false)`,
    /// no mark, no loader-registry record — retried next tick like any
    /// unarmed view.
    NotArmable,
    /// Binding was never attempted: the loader apply was refused by the
    /// silent proven-exit abort (usually a stale dead sibling in the
    /// shared candidate) or additions already closed, while the view
    /// stayed valid. Silent re-arm next tick, no record — the apply
    /// committed nothing and disclosed nothing, so no context exists to
    /// classify. Carries the apply's `changed` resync signal.
    Deferred {
        changed: bool,
    },
}

impl LoaderArmFailure {
    fn ordinary(error: anyhow::Error) -> Self {
        Self::Ordinary(error)
    }

    fn invariant(error: anyhow::Error) -> Self {
        Self::Invariant(error)
    }
}

impl From<anyhow::Error> for LoaderArmFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::ordinary(error)
    }
}

fn generation_checked_mutation<T>(
    mut still_the_same: impl FnMut() -> bool,
    mutate: impl FnOnce() -> T,
) -> GenerationMutation<T> {
    if !still_the_same() {
        return GenerationMutation::PrecheckFailed;
    }
    let value = mutate();
    if still_the_same() {
        GenerationMutation::Committed(value)
    } else {
        GenerationMutation::PostcheckFailed(value)
    }
}

#[cfg(test)]
fn begin_attached_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    drain: impl FnOnce() -> Result<T>,
) -> Result<Result<T>> {
    registry.tombstone(context).map_err(anyhow::Error::msg)?;
    Ok(drain())
}

fn begin_owned_prearm_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    registry_attached: bool,
    errors: &mut Vec<String>,
    drain: impl FnOnce() -> Result<T>,
) -> Option<T> {
    let transition = if registry_attached {
        registry.tombstone(context)
    } else {
        registry.cancel_prepared(context)
    };
    if let Err(error) = transition {
        errors.push(error);
    }
    match drain() {
        Ok(drained) => Some(drained),
        Err(error) => {
            errors.push(format!("post-detach discovery drain failed: {error:#}"));
            None
        }
    }
}

enum LoaderArmOutcome {
    Changed(bool),
    OrdinaryFailure(anyhow::Error),
    GenerationLost {
        changed: bool,
        failure: Option<LoaderArmFailure>,
    },
    Invariant(anyhow::Error),
    NotArmable,
    Deferred {
        changed: bool,
    },
}

fn loader_arm_outcome(
    generation_valid: bool,
    result: std::result::Result<bool, LoaderArmFailure>,
) -> LoaderArmOutcome {
    if !generation_valid {
        let changed = match &result {
            Ok(changed) => *changed,
            Err(LoaderArmFailure::Deferred { changed }) => *changed,
            Err(_) => false,
        };
        return LoaderArmOutcome::GenerationLost {
            changed,
            failure: result.err(),
        };
    }
    match result {
        Ok(changed) => LoaderArmOutcome::Changed(changed),
        Err(LoaderArmFailure::Ordinary(error)) => LoaderArmOutcome::OrdinaryFailure(error),
        Err(LoaderArmFailure::Invariant(error)) => LoaderArmOutcome::Invariant(error),
        Err(LoaderArmFailure::NotArmable) => LoaderArmOutcome::NotArmable,
        Err(LoaderArmFailure::Deferred { changed }) => LoaderArmOutcome::Deferred { changed },
    }
}

fn arm_refreshed_views_with(
    positions: &[usize],
    mut arm: impl FnMut(usize) -> Result<bool>,
) -> Result<bool> {
    let mut changed = false;
    for position in positions {
        changed |= arm(*position)?;
    }
    Ok(changed)
}

/// A record's identity within one batch: who produced it, when, and what.
fn held_record_key(record: &DiscoveryRecord) -> (u64, u64, u8) {
    (record.pid_tgid, record.hook_ts_ns, record.kind)
}

/// Whether an unresolvable record of an ended generation could have announced
/// code that then ran unobserved, so the capture's causal gap is unproven. A
/// loader hit in RT_ADD or RT_DELETE state cannot: dlopen relocates and
/// initializes an object only after the transaction's RT_CONSISTENT, and a
/// deletion adds nothing. Every other record (RT_CONSISTENT or an unreadable
/// state, an export return, an exec) could.
fn record_could_publish_callable_code(record: &DiscoveryRecord) -> bool {
    const RT_ADD: u32 = 1;
    const RT_DELETE: u32 = 2;
    !(record.kind == DISCOVERY_KIND_LOADER && matches!(record.announced_count, RT_ADD | RT_DELETE))
}

/// Whether a loader record may witness a new mapping for the exit-rescan
/// account: every loader state but RT_DELETE (a deletion maps nothing;
/// RT_ADD precedes the mapping, RT_CONSISTENT follows it, and an
/// unreadable state proves neither).
fn loader_record_may_map(record: &DiscoveryRecord) -> bool {
    const RT_DELETE: u32 = 2;
    record.kind == DISCOVERY_KIND_LOADER && record.announced_count != RT_DELETE
}

fn process_view_is_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    id: ProcessViewId,
) -> bool {
    views
        .iter()
        .chain(extra_views.iter().copied())
        .find(|view| view.id() == id)
        .is_some_and(ProcessView::still_the_same)
}

/// 6.14 Option A exit-time verdict for one novel unmatched kind-7
/// exit: `Mapped` (the kernel named a watched-provider slot with no
/// disqualifying refusal) or one `unknown` reason. Publication
/// collapses every non-`Mapped` reason into the single `unknown`
/// count; the reasons exist so each arm stays testable and no
/// negative ("did not map") can be smuggled through an unnamed
/// path. There is deliberately no negative variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitMappingReason {
    Mapped,
    UnknownSharedMm,
    UnknownHooksRefused,
    UnknownLateWatch,
    UnknownLocalFault,
    UnknownEmpty,
}

/// 6.14 Option A capture-local state: the mapped/unknown counts plus
/// the bounded per-PID exec-timing behind the late-watch rule.
/// Active only while extensive mode is armed; the published key is
/// `None` otherwise.
#[derive(Debug, Default)]
pub(crate) struct ExitMappingState {
    enabled: bool,
    mapped: u64,
    unknown: u64,
    execs: BTreeMap<u32, u64>,
    #[cfg(test)]
    reasons: Vec<ExitMappingReason>,
}

impl ExitMappingState {
    fn set_enabled(&mut self, on: bool) {
        self.enabled = on;
    }

    fn enabled(&self) -> bool {
        self.enabled
    }

    /// Record one EXEC observed during the capture. Every EXEC
    /// counts as observed (observation, not authority: no ticket
    /// gate); a re-exec overwrites, and a full table evicts the
    /// smallest PID first, mirroring the Option B stash bound.
    fn note_exec(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.enabled {
            return;
        }
        if self.execs.len() >= elf_needed::HINT_MAX_EXE_STASH_ENTRIES
            && !self.execs.contains_key(&pid)
        {
            self.execs.pop_first();
        }
        self.execs.insert(pid, hook_ts_ns);
    }

    /// An admitted PID's exits match its admission, never a gap, so
    /// its exec timing is dead. Dropping it also bounds the table
    /// against long-lived processes that never gap.
    fn drop_exec_for_pid(&mut self, pid: u32) {
        self.execs.remove(&pid);
    }

    /// Classify one novel unmatched kind-7 exit (the caller checked
    /// the kind) into exactly one split entry, in contract priority
    /// order: refused hooks, shared mm, local fault, late watch,
    /// then named slots. Unarmed captures record nothing. There is
    /// no negative outcome: every non-`Mapped` reason feeds the
    /// single `unknown` count.
    fn classify(&mut self, record: &DiscoveryRecord, hooks_refused: bool) {
        debug_assert_eq!(record.kind, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        if !self.enabled {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let status = record.status_flags;
        let timely_exec = self
            .execs
            .get(&pid)
            .is_some_and(|exec_ts| *exec_ts < record.hook_ts_ns);
        let reason = if hooks_refused || status & DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED != 0 {
            ExitMappingReason::UnknownHooksRefused
        } else if status & DISCOVERY_STATUS_EXIT_MAP_SHARED_MM != 0 {
            ExitMappingReason::UnknownSharedMm
        } else if status & DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT != 0 {
            ExitMappingReason::UnknownLocalFault
        } else if !timely_exec {
            ExitMappingReason::UnknownLateWatch
        // OVERFLOW is deliberately not an arm: named slots still
        // count as `mapped` when the leader record overflowed (the
        // set may be partial, but what is named was observed).
        } else if record.pointers[..RECORD_SLOTS]
            .iter()
            .any(|cell| (1..=u64::from(FILE_SLOTS)).contains(cell))
        {
            ExitMappingReason::Mapped
        } else {
            ExitMappingReason::UnknownEmpty
        };
        match reason {
            ExitMappingReason::Mapped => {
                self.mapped = self.mapped.saturating_add(1);
            }
            _ => {
                self.unknown = self.unknown.saturating_add(1);
            }
        }
        #[cfg(test)]
        self.reasons.push(reason);
    }
}

fn lifecycle_retirement(
    views: &[ProcessView],
    pid: u32,
    hook_ts_ns: u64,
    kind: u8,
) -> Option<(ProcessViewId, RetirementCause)> {
    let view = views
        .iter()
        .filter(|view| view.matches_lifecycle_event(pid, hook_ts_ns))
        .max_by_key(|view| view.admitted_ns())?;
    let cause = match kind {
        DISCOVERY_KIND_EXEC => RetirementCause::ExecRefresh,
        // 6.14 Option A: kind 7 is a leader exit plus the mapping
        // summary, so it retires exactly like kind 6.
        DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
            RetirementCause::ExpectedRemoval
        }
        _ => return None,
    };
    Some((view.id(), cause))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaderExitAssessment {
    AlreadySettled,
    Pending,
    WholeGroupExit,
    LinkLoss,
}

fn settle_leader_exit_view(
    pending: &mut BTreeSet<ProcessViewId>,
    counted: &mut BTreeSet<ProcessViewId>,
    losses: &mut u64,
    view: ProcessViewId,
    original_exited: Result<bool, String>,
) -> LeaderExitAssessment {
    if !pending.contains(&view) {
        return LeaderExitAssessment::AlreadySettled;
    }
    match original_exited {
        Ok(true) => {
            pending.remove(&view);
            LeaderExitAssessment::WholeGroupExit
        }
        Ok(false) => {
            pending.remove(&view);
            if counted.insert(view) {
                *losses = losses.saturating_add(1);
            }
            LeaderExitAssessment::LinkLoss
        }
        Err(_) => LeaderExitAssessment::Pending,
    }
}

fn finalize_pending_leader_exit_views(
    pending: &mut BTreeSet<ProcessViewId>,
    counted: &mut BTreeSet<ProcessViewId>,
    losses: &mut u64,
) {
    for view in std::mem::take(pending) {
        if counted.insert(view) {
            *losses = losses.saturating_add(1);
        }
    }
}

fn finalize_batch_retirement_cause(
    cause: RetirementCause,
    original_current: bool,
) -> RetirementCause {
    if cause == RetirementCause::ExecRefresh && !original_current {
        RetirementCause::GenerationLost
    } else {
        cause
    }
}

fn unmatched_exec_requests_refresh(views: &[ProcessView], pid: u32) -> bool {
    !views.iter().any(|view| view.pid() == pid)
}

/// Whether two mappings are the same file-backed object at a different load
/// base — what an `exec` does to the loader. Everything an identity is made of
/// is unchanged; only the address moved, so this is never a substitute for the
/// exact match, only a reason not to call the mismatch a discovery loss.
fn same_object_remapped(expected: &MapEntry, observed: &MapEntry) -> bool {
    expected != observed
        && ObjectKey::of(expected) == ObjectKey::of(observed)
        && expected.file_offset == observed.file_offset
        && expected.permissions == observed.permissions
        && expected.raw_path == observed.raw_path
}

fn inventory_retirement_cause(
    original_current: bool,
    membership_authoritative: bool,
    still_in_scope: bool,
    refresh_requested: bool,
) -> Option<(RetirementCause, bool)> {
    if membership_authoritative && !still_in_scope {
        Some((RetirementCause::ExpectedRemoval, true))
    } else if !original_current {
        Some((RetirementCause::GenerationLost, false))
    } else if refresh_requested {
        Some((RetirementCause::ExecRefresh, false))
    } else {
        None
    }
}

fn retirement_ready_with(
    cause: RetirementCause,
    original_exited: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    if cause == RetirementCause::ExpectedRemoval {
        original_exited()
    } else {
        Ok(true)
    }
}

fn retirement_ready(cause: RetirementCause, view: &ProcessView) -> Result<bool, String> {
    retirement_ready_with(cause, || view.original_exited())
}

fn process_views_are_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> bool {
    stale_process_views(views, extra_views, ids).is_empty()
}

fn stale_process_views(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    ids.iter()
        .copied()
        // Reserved owners are their own typed identities, never process
        // generations: no `ProcessView` can satisfy them, so comparing
        // them here would report every stable reserved row as stale.
        .filter(|id| Engine::is_process_generation_view(*id))
        .filter(|id| !process_view_is_current(views, extra_views, *id))
        .collect()
}

/// True when every stale view names an original generation that is
/// provably gone two ways: the retained pin answers exited (no live
/// generation, no poll error) and the pid has no live generation right
/// now (reaped, zombie, or dead) — the ordinary end of those processes.
/// Reuse-safe: a pid reused by a live process reads live, and an
/// unreadable pid, an unanswerable pin, or an unknown view reads
/// unproven — all fail closed (loud). The caller holds a non-empty
/// stale set.
fn stale_views_all_dead(
    stale: &BTreeSet<ProcessViewId>,
    views: &[ProcessView],
    extra_views: &[&ProcessView],
) -> bool {
    stale.iter().all(|id| {
        views
            .iter()
            .chain(extra_views.iter().copied())
            .find(|view| view.id() == *id)
            .is_some_and(|view| {
                view.original_exited() == Ok(true) && process::generation_dead(view.pid())
            })
    })
}

/// True when no stale view owns a module with a pending attach target
/// in this candidate: a newcomer that mapped a provider must never
/// vanish silently — its calls were never observed. Ownership runs from
/// the delta slots through the plan summaries to the reconciled scan
/// owner (`ScannedModule.view`). An unmapped slot fails closed (loud).
fn stale_views_own_no_delta_target(
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    candidate
        .delta
        .new
        .iter()
        .chain(&candidate.delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .all(|module| !delta_module_owned_by_stale_view(*module, stale, candidate))
}

/// True when the plan module names a stale view among its reconciled
/// scan owners — or when no scan claims it (fail-closed: an unknown
/// owner keeps the mark).
fn delta_module_owned_by_stale_view(
    module: plan::ModuleId,
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    let Some(summary) = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.id == module)
    else {
        return true;
    };
    let mut known = false;
    for owner in candidate
        .modules
        .iter()
        .filter(|reconciled| reconciled.object == summary.object)
        .map(|reconciled| reconciled.scanned.view)
    {
        known = true;
        if stale.contains(&owner) {
            return true;
        }
    }
    !known
}

fn validate_loader_record_context<'a>(
    registry: &'a mut LoaderRegistry,
    terminal_owner: Option<LoaderContextId>,
    record: &DiscoveryRecord,
    view: ProcessViewId,
    loader: PinnedObjectId,
    mapping: &MapEntry,
) -> std::result::Result<&'a crate::discovery::loader::LoaderContext, String> {
    let record_context = LoaderContextId::from_case_id(record.case_id);
    if terminal_owner == Some(record_context) {
        registry.validate_terminal_hit(
            record_context,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    } else {
        registry.validate_hit(
            record.case_id,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    }
}

fn mapped_object(view: &ProcessView, mapping: &MapEntry, path: &Path) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key: ObjectKey::of(mapping),
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}

/// Which admission window selected one tick's pids, with the classes it
/// classified for the owed ledger: free slots split fresh from backlog
/// under two cursors; scarce slots split pending fresh from pending
/// backlog under one cursor, with rotation candidates appended after
/// both pending classes. Attempts on a backlog member repay the shared
/// owed debt; scarce rotation attempts park the cursor bare, without
/// touching the ledger or the newcomer-attempt set; attempts on any
/// other admitted pid record as the window's fresh class.
enum AdmissionLedger {
    Free {
        backlog: BTreeSet<u32>,
    },
    Scarce {
        backlog: BTreeSet<u32>,
        rotation: BTreeSet<u32>,
    },
}

impl Engine {}

/// Builds unnamed owned-learn proof shells for one scan's eligible
/// modules (decoded tables or interfaces, resolving in these pins):
/// the watch producer's construction. Shells carry no loader naming;
/// the consumer names each under its proving pidfd once a stride
/// credit is available (INV-2).
fn build_owned_learn_proofs(
    modules: &[ScannedModule],
    pins: &PinnedObjects,
    view: ProcessViewId,
) -> Vec<OwnedLearnProof> {
    modules
        .iter()
        .filter(|module| !module.tables.is_empty() || !module.interfaces.is_empty())
        .filter_map(|module| {
            pins.id_for_scanned(module, module.key, &module.path)
                .map(|object| OwnedLearnProof {
                    view,
                    path: module.path.clone(),
                    object,
                    loader_exe: None,
                    loader_unknown_reason: None,
                    module: module.clone(),
                })
        })
        .collect()
}

impl Engine {}

/// The unprivileged stand-in for the loaded `Session` at the discovery seam.
/// Only the dequeue script, the producer counter snapshot, the link-mutation
/// scripts, and the dynamic detach outcome are programmable; every other method
/// is inert so a test can never mistake adapter behavior for Engine behavior.
#[cfg(test)]
pub(crate) mod session_fixture {
    use super::*;
    use crate::attach::attachment_admission;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    #[derive(Default)]
    pub(crate) struct ScriptedSession {
        #[cfg(feature = "h6-reexec-diagnostic")]
        pub(crate) reexec_diagnostic: Option<crate::attach::reexec_diagnostic::Diagnostic>,
        #[cfg(feature = "h6-reexec-diagnostic")]
        pub(crate) diagnostic_at_preflight: Cell<Option<crate::attach::reexec_diagnostic::Record>>,
        pub(crate) capture_policy: Option<CapturePolicy>,
        pub(crate) probes_process_wide: bool,
        pub(crate) pid_continuity: Option<RefCell<crate::attach::PidSessionFixture>>,
        pub(crate) global_retirement: Option<RefCell<crate::attach::RetirementFixture>>,
        /// T4b seam: fail every `prepare_collected_static_retirement` call
        /// (the G9 trigger for pre/post-take prepare errors).
        pub(crate) fail_collected_prepare: Cell<bool>,
        /// Test seam: fail every `begin_collected_static_retirement` call
        /// (the trigger for a begin error before native mutation).
        pub(crate) fail_collected_begin: Cell<bool>,
        /// T4b seam: report a logical retirement leaf (the G24 Singles
        /// twin takes no native path).
        pub(crate) logical_retirement: Cell<bool>,
        /// 6.14 Option A seam: the instance-continuity hooks are live
        /// for this scripted capture. Default false (refused), matching
        /// the trait's fail-closed default; a test proving `mapped` sets
        /// it explicitly, never by relying on the default.
        pub(crate) instance_hooks_live: Cell<bool>,
        pub(crate) dequeues: VecDeque<Result<Option<crate::events::DiscoveryItem>>>,
        /// The staged FIFO, mirroring production: `stage_discovery` moves
        /// scripted ring outcomes here, `discovery_dequeue` serves it
        /// first, and staged items hold shared-allowance credits.
        staged: VecDeque<crate::events::DiscoveryItem>,
        /// Scripted pre-arm link facts (packet 6.13 residual tests): live
        /// slot links plus their attach-complete stamps. Empty unless a test
        /// sets them; production `Session` supplies the real ones.
        pub(crate) scripted_links: BTreeSet<u32>,
        pub(crate) scripted_stamps: BTreeMap<u32, u64>,
        /// When set, every slot an `attach_targets` call attaches gets this
        /// attach-complete stamp (first stamp wins) and a live link, like
        /// the real session's per-slot completion. Unset, attaches leave
        /// neither.
        pub(crate) stamp_attached_slots: Option<u64>,
        /// Scripted revival probe: retired slots reported physically
        /// detached, and detached slots reported counts-final. Empty
        /// unless a test sets them (fail-closed like the trait).
        pub(crate) scripted_revival_detached: BTreeSet<u32>,
        pub(crate) scripted_revival_finalized: BTreeSet<u32>,
        pub(crate) counters: CounterSnapshot,
        /// One entry per upcoming `counter_snapshot` call; `true` fails it.
        counter_script: RefCell<VecDeque<bool>>,
        counter_reads: Cell<u64>,
        pub(crate) detach_exports: Vec<DynamicExportIdentity>,
        pub(crate) detach_failed: bool,
        detach_failures: Vec<String>,
        pub(crate) lifecycle_tracking_unavailable: Option<&'static str>,
        pub(crate) process_creation_tracking_unavailable: Option<&'static str>,
        pub(crate) detached: Vec<LoaderContextId>,
        /// Slot counts of every `detach_slots` call, in order.
        pub(crate) detached_slots: Vec<usize>,
        /// Exact slot identities of every `detach_slots` call, in order.
        pub(crate) detached_slot_indices: Vec<Vec<u32>>,
        /// Exact targets requested through failed-attachment/selection cleanup,
        /// distinct from retirement of accepted coverage.
        pub(crate) failed_cleanup_slot_indices: Vec<Vec<u32>>,
        /// Exact slot identities of every `replace_targets` call, in order.
        pub(crate) replaced_slot_indices: Vec<Vec<u32>>,
        /// Slot indices skipped as ended-watch targets by `attach_targets`
        /// (packet 6.13, R2-D1-7), in call order.
        pub(crate) skipped_ended: Vec<u32>,
        /// One entry per upcoming `detach_slots` call; `true` fails it.
        detach_slot_script: VecDeque<bool>,
        /// One entry per upcoming `detach_slots` call; `true` fails it
        /// before any link mutation, recording no detach failure (a program
        /// fd that cannot be resolved for a group rebuild).
        detach_slot_premutation_script: VecDeque<bool>,
        /// One entry per upcoming `replace_targets` call; `true` fails the
        /// replacement's cleanup detach (all targets fail, the failure is
        /// recorded, `failed_detach` returns set). Later calls succeed.
        replacement_detach_script: VecDeque<bool>,
        /// One entry per upcoming `replace_targets` call; `true` fails the
        /// whole replacement after recording a detach failure. Later calls
        /// succeed.
        replacement_error_script: VecDeque<bool>,
        /// One rebuild report per upcoming `detach_slots` call; later calls
        /// report no rebuild.
        detach_rebuild_script: VecDeque<DetachOutcome>,
        /// Static target slot indices that the next attach reports as failed.
        fail_target_slots: BTreeSet<u32>,
        /// Failed slots the next attach reports as exhaustion-unfinished
        /// (fix6 A3): the engine withholds exactly these for retry.
        exhaust_target_slots: BTreeSet<u32>,
        /// Slot counts of every `attach_targets` call, in order.
        pub(crate) attached_slots: Vec<usize>,
        /// Every attach request's exact `(slot, object, file offset)`
        /// targets in submission order, so a twin can tell a correct plan
        /// from a wrong submitted target.
        pub(crate) attached_requests: Vec<Vec<(u32, PinnedObjectId, u64)>>,
        /// Counter growth staging calls, as plan slot counts at call time.
        pub(crate) staged_counter_calls: Vec<usize>,
        /// Scripted counter staging outcomes, replayed in order.
        pub(crate) counter_stage_script: VecDeque<BankPublication>,
        /// Scripted last staging check name, reported for scripted
        /// `Topology` refusals so tests can pin the refusal text.
        pub(crate) scripted_last_check: Option<&'static str>,
        /// Dynamic exports requested by the Engine, in order.
        pub(crate) dynamic_attach_calls: Vec<DynamicExportIdentity>,
        pub(crate) dynamic_export_links: Vec<(LoaderContextId, PinnedObjectId, u64, u64, HookAbi)>,
        pub(crate) dynamic_attach_reports_added: bool,
        pub(crate) dynamic_loader_attach_calls: usize,
        pub(crate) dynamic_loader_reports_added: bool,
        pub(crate) dynamic_loader_links: Vec<(LoaderContextId, PinnedObjectId, u64, u64)>,
        /// Runs once during the loader-link query, after the engine's first pin check.
        pub(crate) before_dynamic_loader_query: RefCell<Option<Box<dyn FnOnce()>>>,
        /// Runs once before the next loader link is installed. Tests use
        /// actual child I/O here to map a provider after inventory's rescan.
        pub(crate) before_dynamic_loader_attach: Option<Box<dyn FnOnce()>>,
        pub(crate) selection_table_read: Option<(MapEntry, ScannedTable)>,
        /// Killed and reaped from inside `attach_targets`, i.e. exactly between
        /// a generation precheck and its postcheck.
        kill_on_attach: Option<u32>,
        /// Killed and reaped after one dynamic link mutation, before its
        /// generation postcheck.
        kill_on_dynamic_attach: Option<u32>,
        /// Killed and reaped inside the next `attach_dynamic_loader`, i.e.
        /// between a loader arm's generation precheck and its postcheck.
        kill_on_dynamic_loader_attach: Option<u32>,
        /// Pids whose dynamic export attach fails ordinarily: no link is
        /// recorded and no detach bookkeeping is damaged, so the tick stays
        /// open. Mirrors a fixed-purpose attach error, not a refusal.
        fail_dynamic_attach_pids: BTreeSet<u32>,
        /// Refuses every `preflight_targets`, i.e. a pure preflight refusal.
        refuse_preflight: bool,
        /// When set, `preflight_targets` runs the production identity gate
        /// over the candidate's pins (`preflight_pinned_identity`) before
        /// its scripted refusals. Unset, pins are not judged.
        pub(crate) preflight_checks_pins: bool,
        /// One entry per upcoming `preflight_targets` call; `true` refuses
        /// that call. Later calls follow `refuse_preflight`.
        preflight_refusals: RefCell<VecDeque<bool>>,
        /// One entry per upcoming `preflight_targets` call: `Some(pid)` is
        /// killed and reaped inside that call, i.e. a generation lost after
        /// the candidate was built but before its admission reads the views.
        preflight_losses: RefCell<VecDeque<Option<u32>>>,
        /// One entry per upcoming `detach_slots` call: `Some(pid)` is killed
        /// and reaped inside that call, i.e. a generation lost during the
        /// kernel's serialized link teardown, after the candidate's admission
        /// and before the next generation check.
        detach_losses: VecDeque<Option<u32>>,
        pub(crate) preflight_targets: RefCell<Vec<Vec<(u32, PinnedObjectId, u64)>>>,
        /// How many times the Engine staged DISCOVERY off the ring.
        pub(crate) stage_calls: usize,
    }

    /// SIGKILL plus `waitpid`, so the retained generation is provably gone
    /// before the caller's postcheck reads it.
    fn kill_and_reap(pid: u32) {
        let pid = pid as libc::pid_t;
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    }

    impl ScriptedSession {
        fn detach_slots_with_ended(
            &mut self,
            slots: &[plan::Slot],
            ended: Option<(&ProcessView, &crate::attach::EndedPidRetirement)>,
        ) -> Result<DetachOutcome> {
            self.detached_slots.push(slots.len());
            self.detached_slot_indices
                .push(slots.iter().map(|slot| slot.index).collect());
            if let Some(Some(pid)) = self.detach_losses.pop_front() {
                kill_and_reap(pid);
            }
            let untouched_refusal = if slots.is_empty() && self.pid_continuity.is_some() {
                false
            } else {
                self.detach_slot_premutation_script
                    .pop_front()
                    .unwrap_or(false)
            };
            if untouched_refusal {
                bail!("scripted program fd resolution failed before any link mutation");
            }
            let native_failure = if slots.is_empty() && self.pid_continuity.is_some() {
                false
            } else {
                self.detach_slot_script.pop_front().unwrap_or(false)
            };
            let rebuild = self.pid_continuity.as_mut().map(|continuity| match ended {
                Some((owner, proof)) => continuity
                    .borrow_mut()
                    .detach_ended_pid_slots(slots, owner, proof),
                None => continuity.borrow_mut().detach(slots),
            });
            if native_failure {
                self.detach_failures
                    .push("scripted one-shot slot detach failed".into());
                bail!("scripted one-shot slot detach failed");
            }
            Ok(rebuild
                .unwrap_or_else(|| self.detach_rebuild_script.pop_front().unwrap_or_default()))
        }

        /// A session whose ring holds exactly these records and whose producer
        /// counters authorize `loader_hits` loader records.
        pub(crate) fn with_records(
            records: impl IntoIterator<Item = DiscoveryRecord>,
            loader_hits: u64,
        ) -> Self {
            Self {
                dequeues: records
                    .into_iter()
                    .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record))))
                    .collect(),
                counters: CounterSnapshot {
                    loader_hits,
                    ..CounterSnapshot::default()
                },
                ..Self::default()
            }
        }

        /// Schedules the outcome of the next producer-counter reads; `true`
        /// fails that read. Later reads succeed.
        pub(crate) fn fail_counter_reads(&mut self, script: impl IntoIterator<Item = bool>) {
            *self.counter_script.borrow_mut() = script.into_iter().collect();
        }

        pub(crate) fn counter_reads(&self) -> u64 {
            self.counter_reads.get()
        }

        /// A session whose next `attach_targets` kills and reaps `pid`, i.e.
        /// loses the retained generation exactly between a link mutation's
        /// generation precheck and its postcheck.
        pub(crate) fn losing_generation_at_attach(pid: u32) -> Self {
            Self {
                kill_on_attach: Some(pid),
                ..Self::default()
            }
        }

        /// Schedules a generation loss inside the next `attach_targets`
        /// call: kills and reaps `pid` exactly between that link mutation's
        /// generation precheck and its postcheck.
        pub(crate) fn lose_generation_at_attach(&mut self, pid: u32) {
            self.kill_on_attach = Some(pid);
        }

        /// A session whose target preflight refuses every candidate.
        pub(crate) fn refusing_preflight() -> Self {
            Self {
                refuse_preflight: true,
                ..Self::default()
            }
        }

        /// Schedules the outcome of the next `preflight_targets` calls; `true`
        /// refuses that call.
        pub(crate) fn refuse_preflights(&mut self, script: impl IntoIterator<Item = bool>) {
            *self.preflight_refusals.borrow_mut() = script.into_iter().collect();
        }

        /// Schedules generation losses inside the next `preflight_targets`
        /// calls: `Some(pid)` kills and reaps `pid` in that call.
        pub(crate) fn lose_generations_at_preflight(
            &mut self,
            script: impl IntoIterator<Item = Option<u32>>,
        ) {
            *self.preflight_losses.borrow_mut() = script.into_iter().collect();
        }

        /// Schedules the outcome of the next one-shot slot detaches; `true`
        /// fails that call. Later calls succeed.
        pub(crate) fn fail_slot_detaches(&mut self, script: impl IntoIterator<Item = bool>) {
            self.detach_slot_script = script.into_iter().collect();
        }

        /// Schedules `detach_slots` errors raised before any link mutation:
        /// `true` fails that call without recording a detach failure.
        pub(crate) fn fail_slot_detaches_before_mutation(
            &mut self,
            script: impl IntoIterator<Item = bool>,
        ) {
            self.detach_slot_premutation_script = script.into_iter().collect();
        }

        /// Schedules generation losses inside the next `detach_slots` calls:
        /// `Some(pid)` kills and reaps `pid` in that call.
        pub(crate) fn lose_generations_at_detach(
            &mut self,
            script: impl IntoIterator<Item = Option<u32>>,
        ) {
            self.detach_losses = script.into_iter().collect();
        }

        /// Schedules one rebuild report per upcoming `detach_slots` call.
        /// Later calls report no rebuild.
        pub(crate) fn report_slot_rebuilds(
            &mut self,
            script: impl IntoIterator<Item = DetachOutcome>,
        ) {
            self.detach_rebuild_script = script.into_iter().collect();
        }

        pub(crate) fn fail_target_slots(&mut self, slots: impl IntoIterator<Item = u32>) {
            self.fail_target_slots = slots.into_iter().collect();
        }

        pub(crate) fn exhaust_target_slots(&mut self, slots: impl IntoIterator<Item = u32>) {
            self.exhaust_target_slots = slots.into_iter().collect();
        }

        /// Schedules the outcome of the next replacement cleanup detaches;
        /// `true` fails that call's cleanup (mirroring a production
        /// `ReplacementOutcome` with `failed_detach` set). Later calls
        /// succeed.
        pub(crate) fn fail_replacement_detaches(&mut self, script: impl IntoIterator<Item = bool>) {
            self.replacement_detach_script = script.into_iter().collect();
        }

        /// Schedules whole-replacement failures for the next
        /// `replace_targets` calls; `true` fails that call after recording
        /// a detach failure. Later calls succeed.
        pub(crate) fn fail_replacements(&mut self, script: impl IntoIterator<Item = bool>) {
            self.replacement_error_script = script.into_iter().collect();
        }

        pub(crate) fn lose_generation_at_dynamic_attach(&mut self, pid: u32) {
            self.kill_on_dynamic_attach = Some(pid);
        }

        /// Schedules a generation loss inside the next `attach_dynamic_loader`:
        /// kills and reaps `pid` between the loader arm's generation precheck
        /// and its postcheck.
        pub(crate) fn lose_generation_at_dynamic_loader_attach(&mut self, pid: u32) {
            self.kill_on_dynamic_loader_attach = Some(pid);
        }

        pub(crate) fn fail_dynamic_attach_for(&mut self, pid: u32) {
            self.fail_dynamic_attach_pids.insert(pid);
        }

        pub(crate) fn clear_dynamic_attach_failures(&mut self) {
            self.fail_dynamic_attach_pids.clear();
        }
    }

    impl EngineSession for ScriptedSession {
        #[cfg(feature = "h6-reexec-diagnostic")]
        fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
            self.reexec_diagnostic.clone()
        }
        fn static_probes_process_wide(&self) -> bool {
            self.probes_process_wide
        }
        fn has_slot_link(&self, slot: u32) -> bool {
            self.scripted_links.contains(&slot)
                || self
                    .global_retirement
                    .as_ref()
                    .is_some_and(|state| state.borrow().has_slot_link(slot))
                || self
                    .pid_continuity
                    .as_ref()
                    .is_some_and(|state| state.borrow().has_slot_link(slot))
        }
        fn slot_attached_at(&self, slot: u32) -> Option<u64> {
            self.scripted_stamps.get(&slot).copied()
        }
        fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
            self.scripted_revival_detached
                .iter()
                .copied()
                .filter(|slot| retired.contains(&(*slot as usize)))
                .collect()
        }
        fn revival_finalized(&self, slot: u32) -> bool {
            self.scripted_revival_finalized.contains(&slot)
        }
        fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
            self.pid_continuity
                .as_ref()
                .map(|state| state.borrow().gap_summary())
                .unwrap_or_default()
        }
        fn collected_retirement_is_physical(&self) -> bool {
            !self.logical_retirement.get()
        }
        fn prepare_ended_pid_retirement(
            &self,
            view: &ProcessView,
            slots: &[plan::Slot],
        ) -> Option<crate::attach::EndedPidRetirement> {
            self.pid_continuity
                .as_ref()?
                .borrow()
                .prepare_ended_pid_retirement(view, slots)
        }
        fn mutation_stopped(&self) -> bool {
            self.pid_continuity
                .as_ref()
                .is_some_and(|state| !self.detach_failures.is_empty() || state.borrow().stopped())
        }
        fn instance_hooks_refused(&self) -> bool {
            !self.instance_hooks_live.get()
        }
        fn bind_exec(
            &self,
            view: &ProcessView,
            serial: u64,
            record: &DiscoveryRecord,
        ) -> Option<crate::attach::ExecBinding> {
            if self.mutation_stopped() {
                return None;
            }
            self.pid_continuity
                .as_ref()?
                .borrow()
                .bind(view, serial, record)
        }
        fn prepare_preservation(
            &mut self,
            binding: &crate::attach::ExecBinding,
            view: &ProcessView,
            serial: u64,
            slots: &[plan::Slot],
            ordinary: &[plan::Slot],
            objects: &PinnedObjects,
        ) -> Option<crate::attach::PreservationReceipt> {
            if self.mutation_stopped() {
                return None;
            }
            self.pid_continuity
                .as_mut()?
                .borrow_mut()
                .prepare(binding, view, serial, slots, ordinary, objects)
        }
        fn validate_preservation(
            &mut self,
            receipt: &crate::attach::PreservationReceipt,
            binding: &crate::attach::ExecBinding,
            view: &ProcessView,
            serial: u64,
            objects: &PinnedObjects,
        ) -> bool {
            if self.mutation_stopped() {
                return false;
            }
            self.pid_continuity.as_mut().is_some_and(|state| {
                state
                    .borrow_mut()
                    .validate(receipt, binding, view, serial, objects)
            })
        }
        fn capture_policy(&self) -> CapturePolicy {
            self.capture_policy.unwrap_or(CapturePolicy::Allowlisted)
        }

        fn prepare_completed_rearm(
            &mut self,
            binding: &crate::attach::ExecBinding,
            view: &ProcessView,
            serial: u64,
            slots: &[plan::Slot],
            ordinary: &[plan::Slot],
            objects: &PinnedObjects,
        ) -> Option<crate::attach::CompletedRearmReceipt> {
            if self.mutation_stopped() {
                return None;
            }
            self.pid_continuity
                .as_mut()?
                .borrow_mut()
                .prepare_completed_rearm(binding, view, serial, slots, ordinary, objects)
        }

        fn validate_completed_rearm(
            &mut self,
            receipt: &crate::attach::CompletedRearmReceipt,
            binding: &crate::attach::ExecBinding,
            view: &ProcessView,
            serial: u64,
            objects: &PinnedObjects,
        ) -> bool {
            if self.mutation_stopped() {
                return false;
            }
            self.pid_continuity.as_mut().is_some_and(|state| {
                state
                    .borrow_mut()
                    .validate_completed_rearm(receipt, binding, view, serial, objects)
            })
        }

        fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>> {
            if let Some(item) = self.staged.pop_front() {
                return Ok(Some(item));
            }
            self.dequeues.pop_front().unwrap_or(Ok(None))
        }

        fn stage_discovery(
            &mut self,
            quantum: usize,
            engine_held: usize,
        ) -> Result<crate::attach::DiscoveryStageOutcome> {
            self.stage_calls += 1;
            let shared_cap = crate::attach::DiscoveryStage::CAPACITY.saturating_sub(engine_held);
            let mut staged = 0;
            let mut capacity_blocked = false;
            while staged < quantum && self.staged.len() < shared_cap {
                match self.dequeues.pop_front() {
                    Some(Ok(Some(item))) => {
                        self.staged.push_back(item);
                        staged += 1;
                    }
                    Some(outcome) => {
                        self.dequeues.push_front(outcome);
                        break;
                    }
                    None => break,
                }
            }
            if staged < quantum && self.staged.len() >= shared_cap {
                capacity_blocked = true;
            }
            Ok(crate::attach::DiscoveryStageOutcome {
                staged,
                capacity_blocked,
            })
        }

        fn staged_discovery_len(&self) -> usize {
            self.staged.len()
        }

        fn collect_discovery_to_position(
            &mut self,
            _stop: usize,
            quantum: usize,
        ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
            // The script is the Q-bounded content: staged items first
            // (ring order, like the session FIFO), then scripted
            // dequeues, up to one quantum. The scripted Q never moves,
            // so post-Q never fires; backlog reports scripted items
            // past the quantum exactly.
            if quantum == 0 {
                return Ok((Vec::new(), 0, false, true));
            }
            let mut records = Vec::new();
            let mut malformed = 0u64;
            for _ in 0..quantum {
                match EngineSession::discovery_dequeue(self)? {
                    Some(crate::events::DiscoveryItem::Record(record)) => records.push(record),
                    Some(crate::events::DiscoveryItem::Malformed) => {
                        malformed = malformed.saturating_add(1);
                    }
                    None => return Ok((records, malformed, false, false)),
                }
            }
            let backlog = !self.staged.is_empty()
                || matches!(self.dequeues.front(), Some(Ok(Some(_))) | Some(Err(_)));
            Ok((records, malformed, false, backlog))
        }

        fn prepare_collected_static_retirement(
            &mut self,
            q: Option<&CollectedFinishQ>,
            input: &mut Option<RetainedRetirementInput>,
            reserve: &SemanticResourceReserver,
            work: usize,
        ) -> Result<RetirementProgress> {
            anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
            if self.fail_collected_prepare.get() {
                bail!("scripted collected prepare refused");
            }
            let Some(fixture) = self.global_retirement.as_ref() else {
                bail!("scripted leaf has no collected carrier");
            };
            fixture.borrow_mut().collected_prepare(input, reserve, work)
        }

        fn begin_collected_static_retirement(
            &mut self,
            q: Option<&CollectedFinishQ>,
            ticket: &CollectedRetirementTicket,
            work: usize,
        ) -> Result<RetirementProgress> {
            anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
            if self.fail_collected_begin.get() {
                bail!("scripted collected begin refused");
            }
            let Some(fixture) = self.global_retirement.as_ref() else {
                bail!("scripted leaf has no collected carrier");
            };
            fixture.borrow_mut().collected_begin(ticket, work)
        }

        fn poll_collected_static_retirement(
            &mut self,
            q: Option<&CollectedFinishQ>,
            ticket: &CollectedRetirementTicket,
            work: usize,
        ) -> Result<RetirementProgress> {
            anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
            let Some(fixture) = self.global_retirement.as_ref() else {
                bail!("scripted leaf has no collected carrier");
            };
            fixture.borrow_mut().collected_poll(ticket, work)
        }

        fn cancel_collected_static_retirement(
            &mut self,
            input: Option<&RetainedRetirementInput>,
            ticket: Option<&CollectedRetirementTicket>,
            work: usize,
        ) -> Result<RetirementProgress> {
            let Some(fixture) = self.global_retirement.as_ref() else {
                bail!("scripted leaf has no collected carrier");
            };
            fixture.borrow_mut().collected_cancel(input, ticket, work)
        }

        fn defer_collected_partial_groups(
            &mut self,
            q: Option<&CollectedFinishQ>,
            input: &mut Option<RetainedRetirementInput>,
            reserve: &SemanticResourceReserver,
            work: usize,
        ) -> Result<DeferralProgress> {
            anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
            let Some(fixture) = self.global_retirement.as_ref() else {
                bail!("scripted leaf has no collected carrier");
            };
            fixture.borrow_mut().collected_defer(input, reserve, work)
        }

        fn counter_snapshot(&self) -> Result<CounterSnapshot> {
            self.counter_reads
                .set(self.counter_reads.get().saturating_add(1));
            if self
                .counter_script
                .borrow_mut()
                .pop_front()
                .unwrap_or(false)
            {
                bail!("scripted producer counter read failed");
            }
            Ok(self.counters)
        }

        fn events_domain(&self) -> crate::events::EventsDomain {
            crate::events::EventsDomain::test_standin(1)
        }

        fn read_selection_table(
            &mut self,
            view: &ProcessView,
            address: u64,
            layout: LinuxLayout,
            budget: &mut CaptureWorkBudget,
        ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
            self.selection_table_read.take().map_or_else(
                || Engine::read_selection_table(view, address, layout, budget),
                Ok,
            )
        }

        fn detach_failures(&self) -> &[String] {
            &self.detach_failures
        }

        fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
            self.lifecycle_tracking_unavailable
        }

        fn process_creation_tracking_unavailable(&self) -> Option<&str> {
            self.process_creation_tracking_unavailable
        }

        fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()> {
            #[cfg(feature = "h6-reexec-diagnostic")]
            self.diagnostic_at_preflight.set(
                self.reexec_diagnostic
                    .as_ref()
                    .and_then(crate::attach::reexec_diagnostic::Diagnostic::last_record),
            );
            self.preflight_targets.borrow_mut().push(
                targets
                    .iter()
                    .map(|slot| (slot.index, slot.object, slot.file_offset))
                    .collect(),
            );
            if let Some(Some(pid)) = self.preflight_losses.borrow_mut().pop_front() {
                kill_and_reap(pid);
            }
            if let Some(continuity) = &self.pid_continuity {
                continuity.borrow_mut().at_preflight();
            }
            let refused = self
                .preflight_refusals
                .borrow_mut()
                .pop_front()
                .unwrap_or(self.refuse_preflight);
            attachment_admission(&self.detach_failures, !targets.is_empty())?;
            if refused {
                bail!("scripted target preflight refused the candidate");
            }
            if self.preflight_checks_pins {
                crate::attach::preflight_pinned_identity(objects)?;
            }
            Ok(())
        }

        fn attach_targets(
            &mut self,
            slots: &[plan::Slot],
            objects: &PinnedObjects,
            ended: &BTreeSet<plan::AttachKey>,
        ) -> Result<TargetAttachResult> {
            // Mirror production (packet 6.13, R2-D1-7): ended-watch targets
            // skip, and the skip is recorded for the test to assert.
            let filtered: Vec<plan::Slot>;
            let slots: &[plan::Slot] = if ended.is_empty() {
                slots
            } else {
                filtered = slots
                    .iter()
                    .filter(|slot| {
                        let skip = ended.contains(&plan::AttachKey::of(slot));
                        if skip {
                            self.skipped_ended.push(slot.index);
                        }
                        !skip
                    })
                    .cloned()
                    .collect();
                &filtered
            };
            if !slots.is_empty()
                && self
                    .global_retirement
                    .as_ref()
                    .is_some_and(|state| state.borrow().blocking())
            {
                bail!("actual global retirement quarantine blocks attachment");
            }
            attachment_admission(&self.detach_failures, !slots.is_empty())?;
            self.attached_slots.push(slots.len());
            self.attached_requests.push(
                slots
                    .iter()
                    .map(|slot| (slot.index, slot.object, slot.file_offset))
                    .collect(),
            );
            let physical = self
                .pid_continuity
                .as_mut()
                .map(|continuity| continuity.borrow_mut().attach(slots, objects));
            if let Some(pid) = self.kill_on_attach.take() {
                kill_and_reap(pid);
            }
            if let Some(physical) = physical {
                return physical;
            }
            if let Some(stamp) = self.stamp_attached_slots {
                for slot in slots
                    .iter()
                    .filter(|slot| !self.fail_target_slots.contains(&slot.index))
                {
                    self.scripted_stamps.entry(slot.index).or_insert(stamp);
                    self.scripted_links.insert(slot.index);
                }
            }
            Ok((
                slots
                    .iter()
                    .filter(|slot| self.fail_target_slots.contains(&slot.index))
                    .map(|slot| slot.index)
                    .collect(),
                Vec::new(),
            ))
        }

        fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
            self.exhaust_target_slots.clone()
        }

        fn stage_counter_growth(
            &mut self,
            plan: &mut plan::AttachPlan,
            objects: &PinnedObjects,
            reserve: &SemanticResourceReserver,
        ) -> BankPublication {
            let _ = (objects, reserve);
            self.staged_counter_calls.push(plan.slots.len());
            let publication =
                self.counter_stage_script
                    .pop_front()
                    .unwrap_or(BankPublication::Refused(BankRefusal::Shape(
                        BankShapeCause::StagedWithoutBanks,
                    )));
            // Mirror real staging: publication consumes the scripted
            // extent; refusals leave the plan untouched.
            if let BankPublication::Published { extent, .. } = publication {
                let _ = plan.consume_counter_extent(extent.first, extent.end);
            }
            publication
        }

        fn last_counter_stage_check(&self) -> Option<&'static str> {
            self.scripted_last_check
        }

        fn replace_targets(
            &mut self,
            plan: &mut plan::AttachPlan,
            slots: &[plan::Slot],
            objects: &PinnedObjects,
        ) -> Result<ReplacementOutcome> {
            self.replaced_slot_indices
                .push(slots.iter().map(|slot| slot.index).collect());
            attachment_admission(&self.detach_failures, !slots.is_empty())?;
            if self.replacement_error_script.pop_front().unwrap_or(false) {
                for slot in slots {
                    plan.deactivate(slot.index);
                }
                self.detach_failures
                    .push("scripted replacement failed after a detach failure".into());
                bail!("scripted replacement attach failed");
            }
            if self.replacement_detach_script.pop_front().unwrap_or(false) {
                for slot in slots {
                    plan.deactivate(slot.index);
                }
                self.detach_failures
                    .push("scripted replacement detach failed".into());
                return Ok(ReplacementOutcome {
                    completed: Vec::new(),
                    failed_detach: true,
                    rebuild: DetachOutcome::default(),
                });
            }
            if let Some(continuity) = &mut self.pid_continuity {
                let attached = continuity.borrow_mut().attach(slots, objects);
                let (failed, completed) = match attached {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        for slot in slots {
                            plan.deactivate(slot.index);
                        }
                        return Err(error);
                    }
                };
                let failed_slots: Vec<_> = slots
                    .iter()
                    .filter(|slot| failed.contains(&slot.index))
                    .cloned()
                    .collect();
                let rebuild = continuity.borrow_mut().detach(&failed_slots);
                for slot in failed_slots {
                    plan.deactivate(slot.index);
                }
                return Ok(ReplacementOutcome {
                    completed,
                    rebuild,
                    failed_detach: false,
                });
            }
            Ok(ReplacementOutcome::default())
        }

        fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
            self.detach_slots_with_ended(slots, None)
        }
        fn begin_global_static_retirement(
            &mut self,
            slots: &[plan::Slot],
        ) -> Result<Option<RetirementTicket>> {
            self.global_retirement
                .as_ref()
                .map_or(Ok(None), |state| state.borrow_mut().begin(slots))
        }
        fn global_retirement_blocking(&self) -> bool {
            self.global_retirement
                .as_ref()
                .is_some_and(|state| state.borrow().blocking())
        }
        fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
            self.global_retirement
                .as_ref()
                .map_or(RetirementPoll::Refused, |state| {
                    state.borrow_mut().poll(ticket)
                })
        }

        fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
            self.failed_cleanup_slot_indices
                .push(slots.iter().map(|slot| slot.index).collect());
            self.detach_slots_with_ended(slots, None)
        }

        fn detach_ended_pid_slots(
            &mut self,
            slots: &[plan::Slot],
            owner: &ProcessView,
            proof: &crate::attach::EndedPidRetirement,
        ) -> Result<DetachOutcome> {
            self.detach_slots_with_ended(slots, Some((owner, proof)))
        }

        fn has_dynamic_loader(
            &self,
            context: LoaderContextId,
            object: PinnedObjectId,
            file_offset: u64,
            cookie: u64,
        ) -> bool {
            if let Some(before_query) = self.before_dynamic_loader_query.borrow_mut().take() {
                before_query();
            }
            self.dynamic_loader_links
                .contains(&(context, object, file_offset, cookie))
        }

        fn has_dynamic_export(
            &self,
            context: LoaderContextId,
            target: (PinnedObjectId, u64),
            cookie: u64,
            abi: HookAbi,
        ) -> bool {
            self.dynamic_export_links
                .contains(&(context, target.0, target.1, cookie, abi))
        }

        fn attach_dynamic_export(
            &mut self,
            context: LoaderContextId,
            pid: u32,
            target: (PinnedObjectId, u64),
            cookie: u64,
            abi: HookAbi,
            _: &PinnedObjects,
        ) -> Result<(bool, Option<u64>)> {
            if self.has_dynamic_export(context, target, cookie, abi) {
                return Ok((false, None));
            }
            if self.fail_dynamic_attach_pids.contains(&pid) {
                bail!("scripted dynamic export attach failed");
            }
            attachment_admission(&self.detach_failures, true)?;
            self.dynamic_export_links
                .push((context, target.0, target.1, cookie, abi));
            self.dynamic_attach_calls.push(DynamicExportIdentity {
                object: target.0,
                file_offset: target.1,
                cookie,
                abi,
            });
            if self.kill_on_dynamic_attach.take().is_some() {
                kill_and_reap(pid);
            }
            Ok((self.dynamic_attach_reports_added, None))
        }

        fn attach_dynamic_loader(
            &mut self,
            context: LoaderContextId,
            _: u32,
            object: PinnedObjectId,
            file_offset: u64,
            cookie: u64,
            _: &PinnedObjects,
        ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
            let identity = (context, object, file_offset, cookie);
            if self.dynamic_loader_links.contains(&identity) {
                return Ok(false);
            }
            if let Some(before_attach) = self.before_dynamic_loader_attach.take() {
                before_attach();
            }
            attachment_admission(&self.detach_failures, true)
                .map_err(DynamicLoaderAttachFailure::Registry)?;
            self.dynamic_loader_links.push(identity);
            self.dynamic_loader_attach_calls += 1;
            if let Some(pid) = self.kill_on_dynamic_loader_attach.take() {
                kill_and_reap(pid);
            }
            Ok(self.dynamic_loader_reports_added)
        }

        fn detach_dynamic_context(
            &mut self,
            context: LoaderContextId,
        ) -> (Vec<DynamicExportIdentity>, bool) {
            self.detached.push(context);
            self.dynamic_export_links
                .retain(|identity| identity.0 != context);
            self.dynamic_loader_links
                .retain(|identity| identity.0 != context);
            if self.detach_failed {
                self.detach_failures
                    .push("scripted dynamic detach failed".into());
            }
            (self.detach_exports.clone(), self.detach_failed)
        }

        fn arm_pause(&mut self) -> Result<()> {
            Ok(())
        }

        fn pause_state(&self) -> Result<Option<u64>> {
            Ok(None)
        }

        fn remove_pause(&mut self) -> Result<Option<u64>> {
            Ok(None)
        }
    }
}

/// Per-arm aggregate counts for the startup `loader_arming` marker.
struct InitialArmCounts {
    views: u64,
    gated: u64,
    attempted: u64,
    attached: u64,
}

/// Real-lifecycle setup and observation for the crate's terminal-authority
/// tests. Nothing here reimplements Engine behavior; it only builds the exact
/// starting state and reports the private journal/batch it produced.
#[cfg(test)]
impl Engine {}

#[cfg(test)]
#[path = "engine_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "view_ids/differential.rs"]
mod view_ids_differential;

#[cfg(test)]
#[path = "prearm_witness_tests.rs"]
mod prearm_witness_tests;

#[cfg(test)]
#[path = "engine_counter_tests.rs"]
mod counter_tests;

#[cfg(test)]
#[path = "trace_system_seed_tests.rs"]
mod trace_system_seed_tests;

#[cfg(test)]
#[path = "publication_tests.rs"]
pub(crate) mod publication_tests;

#[cfg(test)]
#[path = "pressure_native_tests.rs"]
pub(crate) mod pressure_native_tests;

#[cfg(test)]
#[path = "flood_admission_tests.rs"]
pub(crate) mod flood_admission_tests;

#[cfg(test)]
mod reexec_diagnostic_evaluation_tests {
    use super::session_fixture::ScriptedSession;
    use super::*;
    use std::cell::Cell;

    #[cfg(feature = "h6-reexec-diagnostic")]
    use crate::attach::reexec_diagnostic::{Diagnostic, Outcome};

    #[cfg(feature = "h6-reexec-diagnostic")]
    fn active_session(diag: &Diagnostic, refused: bool) -> ScriptedSession {
        let mut session = if refused {
            ScriptedSession::refusing_preflight()
        } else {
            ScriptedSession::default()
        };
        session.reexec_diagnostic = Some(diag.clone());
        session
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    #[test]
    fn reexec_diagnostic_first_final_candidate_surround_actual_assembly() {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for pass in [
            InventoryDiagnosticPass::First,
            InventoryDiagnosticPass::Final,
        ] {
            let diag = Diagnostic::selected(true, true).unwrap();
            diag.matched_exec();
            let session = active_session(&diag, false);
            let calls = Cell::new(0);
            let before_operation = Cell::new(None);
            let removed = BTreeSet::new();
            let mut engine = Engine::empty();
            let candidate = inventory_candidate_observed(
                &session,
                pass,
                || [Some(0); 4],
                || {
                    calls.set(calls.get() + 1);
                    before_operation.set(diag.last_record());
                    engine.inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
                },
            )
            .unwrap();
            let control = Engine::empty()
                .inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
                .unwrap();
            assert_eq!(calls.get(), 1, "the real assembly must execute once");
            assert_eq!(
                (
                    candidate.plan.slots.len(),
                    candidate.delta.new.len(),
                    candidate.delta.replace.len(),
                    candidate.delta.retire.len(),
                    candidate.views.clone()
                ),
                (
                    control.plan.slots.len(),
                    control.delta.new.len(),
                    control.delta.replace.len(),
                    control.delta.retire.len(),
                    control.views.clone()
                ),
                "the actual candidate result must remain unchanged"
            );
            observed.push((
                before_operation
                    .get()
                    .map(|record| (record.phase, record.outcome)),
                diag.last_record()
                    .map(|record| (record.phase, record.outcome)),
            ));
            expected.push((
                Some((pass.candidate_phase(), Outcome::Begin)),
                Some((pass.candidate_phase(), Outcome::Ok)),
            ));
        }
        assert_eq!(
            observed, expected,
            "first/final boundaries must surround actual assembly"
        );
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    #[test]
    fn reexec_diagnostic_first_final_candidate_errors_propagate_once() {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for pass in [
            InventoryDiagnosticPass::First,
            InventoryDiagnosticPass::Final,
        ] {
            let diag = Diagnostic::selected(true, true).unwrap();
            diag.matched_exec();
            let session = active_session(&diag, false);
            let calls = Cell::new(0);
            let before_operation = Cell::new(None);
            let result: Result<()> = inventory_candidate_observed(
                &session,
                pass,
                || [Some(0); 4],
                || {
                    calls.set(calls.get() + 1);
                    before_operation.set(diag.last_record());
                    Err(anyhow!("scripted assembly failure"))
                },
            );
            assert_eq!(calls.get(), 1, "the fallible operation must execute once");
            assert_eq!(result.unwrap_err().to_string(), "scripted assembly failure");
            observed.push((
                before_operation
                    .get()
                    .map(|record| (record.phase, record.outcome)),
                diag.last_record()
                    .map(|record| (record.phase, record.outcome)),
            ));
            expected.push((
                Some((pass.candidate_phase(), Outcome::Begin)),
                Some((pass.candidate_phase(), Outcome::Error)),
            ));
        }
        assert_eq!(
            observed, expected,
            "first/final error results require their own boundaries"
        );
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    #[test]
    fn reexec_diagnostic_first_final_admission_surround_actual_preflight_refusals() {
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for pass in [
            InventoryDiagnosticPass::First,
            InventoryDiagnosticPass::Final,
        ] {
            for (refused, stale) in [(false, false), (true, false), (false, true)] {
                let diag = Diagnostic::selected(true, true).unwrap();
                diag.matched_exec();
                let session = active_session(&diag, refused);
                let control_session = if refused {
                    ScriptedSession::refusing_preflight()
                } else {
                    ScriptedSession::default()
                };
                let removed = BTreeSet::new();
                let mut engine = Engine::empty();
                let mut candidate = engine
                    .inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
                    .unwrap();
                if stale {
                    candidate.views.insert(ProcessViewId(77));
                }
                let control = engine.inventory_candidate_admission(
                    &control_session,
                    &candidate,
                    &removed,
                    &[],
                    &BTreeSet::new(),
                );
                let calls = Cell::new(0);
                let admission = inventory_admission_observed(
                    &session,
                    pass,
                    || [Some(0); 4],
                    || {
                        calls.set(calls.get() + 1);
                        engine.inventory_candidate_admission(
                            &session,
                            &candidate,
                            &removed,
                            &[],
                            &BTreeSet::new(),
                        )
                    },
                );
                assert_eq!(calls.get(), 1);
                assert_eq!(
                    session.preflight_targets.borrow().len(),
                    1,
                    "the real preflight must execute once"
                );
                assert_eq!(control_session.preflight_targets.borrow().len(), 1);
                assert_eq!(admission.targets_ok, control.targets_ok);
                assert!(admission.stale_views == control.stale_views);
                assert!(admission.missing_contexts == control.missing_contexts);
                assert!(admission.newly_rejected_keys == control.newly_rejected_keys);
                assert_eq!(
                    admission.refuses_candidate(),
                    refused || stale,
                    "the fixture must reach its intended actual admission branch"
                );
                observed.push((
                    session
                        .diagnostic_at_preflight
                        .get()
                        .map(|record| (record.phase, record.outcome)),
                    diag.last_record()
                        .map(|record| (record.phase, record.outcome)),
                ));
                expected.push((
                    Some((pass.admission_phase(), Outcome::Begin)),
                    Some((
                        pass.admission_phase(),
                        if refused || stale {
                            Outcome::Refused
                        } else {
                            Outcome::Ok
                        },
                    )),
                ));
            }
        }
        assert_eq!(
            observed, expected,
            "first/final actual admission refusals require boundaries"
        );
    }

    #[cfg(not(feature = "h6-reexec-diagnostic"))]
    #[test]
    fn reexec_diagnostic_off_candidate_admission_do_work_once_without_metadata() {
        let session = ScriptedSession::default();
        let removed = BTreeSet::new();
        let metadata = Cell::new(0);
        let calls = Cell::new(0);
        let mut engine = Engine::empty();
        let candidate = inventory_candidate_observed(
            &session,
            InventoryDiagnosticPass::First,
            || {
                metadata.set(metadata.get() + 1);
                panic!("disabled candidate metadata evaluated")
            },
            || {
                calls.set(calls.get() + 1);
                engine.inventory_candidate(&removed, &[], &[], vec![], &BTreeSet::new())
            },
        )
        .unwrap();
        let admission = inventory_admission_observed(
            &session,
            InventoryDiagnosticPass::Final,
            || {
                metadata.set(metadata.get() + 1);
                panic!("disabled admission metadata evaluated")
            },
            || {
                calls.set(calls.get() + 1);
                engine.inventory_candidate_admission(
                    &session,
                    &candidate,
                    &removed,
                    &[],
                    &BTreeSet::new(),
                )
            },
        );
        assert_eq!(calls.get(), 2);
        assert!(admission.targets_ok && !admission.refuses_candidate());
        assert_eq!(session.preflight_targets.borrow().len(), 1);
        assert_eq!(metadata.get(), 0);
    }
}

#[cfg(test)]
mod backlog_transfer_tests {
    use super::session_fixture::ScriptedSession;
    use super::*;

    fn loader_record_for(context: LoaderContextId, pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LOADER;
        record.case_id = (context.get() - 1) as u8;
        record.pid_tgid = u64::from(pid) << 32;
        record
    }

    fn exec_record_for(pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_EXEC;
        record.pid_tgid = u64::from(pid) << 32;
        record.hook_ts_ns = u64::MAX;
        record
    }

    fn leader_exit_record_for(pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LEADER_EXIT;
        record.pid_tgid = u64::from(pid) << 32;
        record
    }

    fn terminal_export() -> DynamicExportIdentity {
        DynamicExportIdentity {
            object: PinnedObjectId(7),
            file_offset: 0x10,
            cookie: 1,
            abi: HookAbi::FunctionList,
        }
    }

    fn queued(record: DiscoveryRecord) -> QueuedDiscoveryRecord {
        QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }
    }

    /// H5 transfer seam: deferred leader exits stay owned while the
    /// backlog quantum's nested pulls run, so they count against the
    /// nested budget. At full occupancy the retirement drain reads
    /// nothing fresh past the shared allowance.
    #[test]
    fn deferred_exits_count_against_backlog_nested_pull_budget() {
        const DEFERRED: usize = 8;
        const SPARES: usize = 16;
        let pid = std::process::id();
        let (mut engine, owner) = Engine::retiring_loader_context(pid);
        engine.scope = Scope::System;
        // A full take: loader records for the retiring view plus
        // deferred exits for unknown pids; the rest fills occupancy
        // with filler that never names the retained pid.
        for _ in 0..(LIVE_DISCOVERY_DRAIN_QUANTUM - DEFERRED) {
            engine
                .pending_discovery_records
                .push(queued(loader_record_for(owner, pid)));
        }
        for index in 0..DEFERRED {
            engine
                .pending_discovery_records
                .push(queued(leader_exit_record_for(7_000_000 + index as u32)));
        }
        for index in 0..(DISCOVERY_HELD_CAP - LIVE_DISCOVERY_DRAIN_QUANTUM) {
            engine
                .pending_discovery_records
                .push(queued(exec_record_for(5_000_000 + index as u32)));
        }
        assert_eq!(engine.pending_discovery_records.len(), DISCOVERY_HELD_CAP);
        let mut session = ScriptedSession::default();
        session.detach_exports = vec![terminal_export()];
        session.dequeues.extend((0..SPARES).map(|_| {
            Ok(Some(crate::events::DiscoveryItem::Record(
                loader_record_for(owner, pid),
            )))
        }));
        engine
            .service_backlog_quantum(&mut session)
            .expect("the backlog quantum runs");
        assert_eq!(
            session.dequeues.len(),
            SPARES,
            "no fresh reads past the shared allowance"
        );
        assert!(
            engine.discovery_held_len() + session.staged_discovery_len() <= DISCOVERY_HELD_CAP,
            "retained holdings stay within the shared allowance"
        );
    }
}

#[cfg(test)]
mod view_log_tests {
    use super::*;

    #[test]
    fn view_log_records_allocations_and_releases_with_gapless_ordinals() {
        let mut engine = Engine::empty();
        assert!(engine.view_log().is_empty());
        let first = engine.allocate_view_id().unwrap();
        let second = engine.allocate_view_id().unwrap();
        assert_eq!(engine.view_log().len(), 2);
        let ordinals: Vec<usize> = engine
            .view_log()
            .iter()
            .map(|entry| entry.ordinal)
            .collect();
        assert_eq!(ordinals, vec![1, 2]);
        assert!(
            engine
                .view_log()
                .iter()
                .all(|entry| entry.kind == ViewLogKind::Allocated)
        );
        assert!(
            engine
                .view_log()
                .iter()
                .all(|entry| entry.armed == ViewLogArmed::Unarmed)
        );
        engine.release_view_id(first);
        engine.release_view_id(second);
        assert_eq!(engine.view_log().len(), 4);
        let kinds: Vec<ViewLogKind> = engine.view_log().iter().map(|entry| entry.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ViewLogKind::Allocated,
                ViewLogKind::Allocated,
                ViewLogKind::Released,
                ViewLogKind::Released,
            ]
        );
        let ordinals: Vec<usize> = engine
            .view_log()
            .iter()
            .map(|entry| entry.ordinal)
            .collect();
        assert_eq!(ordinals, vec![1, 2, 3, 4]);
    }
}

#[cfg(test)]
mod missing_named_process_tests {
    use super::missing_named_process_message;

    #[test]
    fn gone_pid_names_a_missing_process_while_a_live_pid_stays_unknown() {
        // A PID above any host ceiling never named a process.
        assert_eq!(
            missing_named_process_message(99_999_999),
            "no process with PID 99999999 (it exited, or the PID is mistyped)"
        );
        // This test process is alive: a missing view for it must never
        // read as a missing process.
        assert_eq!(
            missing_named_process_message(std::process::id()),
            format!(
                "process with PID {} could not be scanned; its modules are unknown, not absent",
                std::process::id()
            )
        );
    }
}

/// O-Module wiring: projection stamps the `--module` inputs that
/// matched nothing onto discovery evidence. Lives here — not in
/// `engine_tests.rs`, which a sibling lane owns — beside the other
/// inline projection tests.
#[cfg(test)]
mod unmatched_module_projection_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn project_capture_facts_names_module_hints_that_matched_nothing() {
        let mut engine = Engine::empty();
        engine.module_hints = vec![PathBuf::from("/nonexistent/pkcs11.so")];
        engine.project_capture_facts();
        assert_eq!(
            engine.discovery.unmatched_modules,
            vec!["/nonexistent/pkcs11.so".to_string()]
        );
    }

    #[test]
    fn project_capture_facts_omits_unmatched_modules_without_hints() {
        let mut engine = Engine::empty();
        engine.project_capture_facts();
        assert!(
            engine.discovery.unmatched_modules.is_empty(),
            "no hints, no disclosure"
        );
    }
}
