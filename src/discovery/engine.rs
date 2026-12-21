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
mod counter_refusals;
mod finish;
mod getter;
mod graph;
mod initial;
mod initial_plan;
mod leader_exit;
mod learn;
mod loader;

mod loader_arm;
pub(crate) mod module_only;
mod owned_watch;
mod pressure;
mod records;

mod records_dispatch;
mod refresh;
mod resume_arm;
mod retire;
mod scan_orch;
mod selection;
pub(crate) mod skip_dedup;
mod telemetry;
mod tick;
mod trace;
mod views;

use self::carried::*;
use self::initial::*;

use self::initial_plan::*;
pub(crate) use self::module_only::count_trusted_reservation_rows;

use self::cgroup::*;
pub(crate) use self::counter_refusals::{
    counter_growth_refusal_text, counter_staging_refusal_text,
};
use self::finish::*;
use self::getter::*;
use self::graph::*;
use self::leader_exit::*;
use self::learn::*;
use self::loader::*;

use self::loader_arm::*;
use self::owned_watch::*;
use self::pressure::*;
use self::records::*;
use self::refresh::*;
use self::resume_arm::*;
pub(crate) use self::retire::EngineSession;
use self::retire::*;
use self::scan_orch::*;
use self::selection::*;
use self::telemetry::*;
use self::tick::*;
use self::trace::*;
use self::views::*;

use crate::attach::detailed_identity::{
    CgroupAction, ProofSession, SeedId, TraceCandidateBody, TraceIo, TraceProofUnknown,
    TraceServiceProgress, TraceWorkError, VerifiedTraceSeed,
};
/// Constructors remain inside this scheduling owner; copies share allowance.
#[derive(Clone, Default)]
pub(crate) struct TraceWorkTicket {
    state: Option<std::sync::Arc<std::sync::Mutex<TraceWorkState>>>,
    cgroup_deadline: Option<u64>,
    cgroup_pending: Option<SeedId>,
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
                reads: TRACE_TICKET_READ_ALLOWANCE,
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
#[derive(Clone, Copy)]
enum TracePhase {
    Arming,
    Health,
    Settlement,
    Seeding,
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
    /// Settled proofs that stayed unproven: one per parked doubt
    /// (informational: the fixed-name gap row carries the verdict,
    /// never this count).
    learned_proof_gaps: u64,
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
    /// Test-only staging: file one typed deferral between the tick's
    /// First and Final candidate builds. Same shape, new counts: the
    /// row count is unchanged, so only a fence comparing rows (not
    /// lengths) sees it. The reuse twin arms this on both engines.
    #[cfg(test)]
    restage_deferral_between_builds_for_test: Option<(String, skip_dedup::DeferralReason)>,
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
    /// `--module-only` provider files; empty ⇒ ordinary scanning. The
    /// stored list is the mode for every later gate (live ticks, file
    /// learning, verdict carve): set once in `discover_plan`, never
    /// mutated after.
    module_only: Vec<PathBuf>,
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
    /// In-hand pins for the order ledger: refcounts by (dispatch
    /// depth, pid) over the transient record vectors no container scan
    /// can see (the retiring frame's own just-received vector, dispatch
    /// entry snapshots, preseed slices, retain/install vectors,
    /// diverted slices). Retirement runs only at a frame start behind
    /// a ring-drain proof and keeps an entry while its pid is pinned
    /// here or named by a record parked in
    /// `pending_discovery_records` or `terminal_batch`; views, queue
    /// slots and /proc liveness pin nothing (no native probes). Each
    /// dispatch frame pins at its own depth and the outer wrapper
    /// drains the frame's depth on every return (Ok or Err), so nested
    /// frames pair independently and fatal `?` paths cannot leak pins;
    /// preseed/retain/install pairs pin and unpin within one call. A
    /// pin without its release wedges toward the honest PARTIAL, never
    /// a hole; unpinning saturates with a debug assertion.
    exit_order_pin_counts: BTreeMap<(u32, u32), usize>,
    /// Current dispatch nesting depth for [`Self::exit_order_pin_counts`].
    exit_order_pin_depth: u32,
    /// DISCOVERY items that entered the Engine, records plus malformed,
    /// advanced only in `charge_discovery_drain`: the single intake
    /// point every session take (delivered or dropped) reaches. The
    /// ring-drain proof compares it against the session's consumed
    /// count; any take the Engine never counted fails the proof
    /// instead of retiring early.
    discovery_received: u64,
    /// The last ring-drain proof outcome, kept for typed tests: the
    /// refusal variant names exactly which clause failed.
    exit_order_ring_proof_last: ExitOrderRingProof,
    /// Per-variant tally of ring-drain proof outcomes.
    exit_order_ring_proof_tally: ExitOrderRingProofTally,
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
    /// Views whose export or static hook work an attach skipped while
    /// additions were closed, owed until an export attach attempts the
    /// view again (`getter/skipped_exports.rs`). `true` while the batch
    /// tail still owes the refresh request: the loader-record scan has no
    /// pass of its own that could request it. One still owed at capture
    /// end is named, never silent.
    closed_skip_debt: BTreeMap<ProcessViewId, bool>,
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
    /// Pending deferred-arm resume intents with the stride rotation cursor.
    resume_arms: ResumeArmState,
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
    /// Forces the resume stride's post-arm frame check to read spent
    /// once: the attempt runs, then the export leg deterministically
    /// takes the re-record/re-request path. Consumed on read.
    #[cfg(test)]
    pub(crate) lose_frame_after_arm_for_test: bool,
    /// Forces the resume stride's next arm attempt to fail once at the
    /// call boundary: the attempt runs, then the error handoff
    /// deterministically re-drives the popped intent as a refresh and
    /// propagates. Consumed on read.
    #[cfg(test)]
    pub(crate) fail_stride_arm_for_test: bool,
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

/// Named gap for a capture work interval that exhausted the renewing
/// work ceiling (controller ruling 11:38): fixed text, so the
/// published output keeps one entry however many intervals exhaust.
pub(crate) const WORK_INTERVAL_GAP_SUBJECT: &str = "live discovery work budget";
pub(crate) const WORK_INTERVAL_GAP_REASON: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";

#[cfg(test)]
impl Engine {}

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

const MAX_LIVE_SELECTION_TUPLES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExactSelectionTable {
    view: ProcessViewId,
    provider: PinnedTimingKey,
    address: u64,
    file_offset: u64,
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

fn insert_selection_loss(history: &mut CaptureHistory, reason: &str) {
    insert_selection_loss_for(history, "live interface selection", reason);
}

fn selection_table_key(claim: &SelectionClaimKey) -> SelectionTableKey {
    SelectionTableKey {
        view: claim.view,
        provider: claim.provider.clone(),
        version: claim.version,
        flags: claim.flags,
    }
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

type InventoryNewView = (ProcessView, Vec<ScannedModule>, PinnedObjects);
type PendingViewRetirements = BTreeMap<ProcessViewId, RetirementCause>;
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

/// What a pressure service pass must leave untouched. `pids` names every
/// pid an undispatched owned record requires; `block_all` shields every
/// retained context when some owned record's ownership cannot be narrowed
/// to a pid at all.
#[derive(Debug, Clone, Default)]
struct PressureProtection {
    pids: BTreeSet<u32>,
    block_all: bool,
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

#[derive(Clone)]
struct CountOnlySeedWork {
    object: PinnedObjectId,
    object_path: String,
    file_offset: u64,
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RequiredTarget {
    object: PinnedObjectId,
    file_offset: u64,
    name: String,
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

/// The exit-order ledger starts retiring only once it holds this many
/// entries: a quarter of the bound, so each proof-gated sweep is
/// amortised over at least 256 exits instead of running per frame.
pub(crate) const EXIT_ORDER_RETIRE_FLOOR: usize = MAX_SCAN_PIDS / 4;

/// The subject of a skip still unattached at capture end.
pub(crate) const UNPAID_SKIP_SUBJECT: &str = "live export hook";

/// The reason of a skip still unattached at capture end (KI-54): calls
/// through the hooks it skipped were not counted.
pub(crate) const UNPAID_SKIP_REASON: &str =
    "export hooks skipped while additions were closed were not attached again before capture end";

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
                    lost.push(
                        skip_dedup::DeferralReason::InvisibleMembers { invisible }
                            .skipped(&label_dir.display().to_string()),
                    );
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

/// One newcomer queue age in whole milliseconds: first-observed-ready minus
/// first-seen. Either endpoint missing (a failed clock read, a dropped
/// mark) samples unknown — never an invented zero.
fn newcomer_age_ms(first_seen_ns: Option<u64>, now_ns: Option<u64>) -> Option<u64> {
    let (seen, now) = (first_seen_ns?, now_ns?);
    Some(now.saturating_sub(seen) / 1_000_000)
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

/// Categorical over-cap diagnostic: the actual selected count out of the
/// enumerated count, the cap, and the selection method. Selection is
/// provider-rarity order, not a pid prefix, so the message must never say
/// "first N". Never names pids or paths. Refresh passes only new candidates
/// (known views excluded); it must not claim successful scans.
/// Capture discovery's published over-cap record. `inspect --system` and
/// `inventory --system` publish their own (C1b): past the cap they
/// attribute unselected processes by exact maps identity, so their record
/// says what remained unexamined instead.
pub(crate) fn scan_cap_deferral(
    total: usize,
    selected: usize,
    cap: usize,
    live: bool,
) -> skip_dedup::DeferralReason {
    skip_dedup::DeferralReason::ScanCap {
        total,
        selected,
        limit: cap,
        form: if live {
            skip_dedup::ScanCapForm::Live
        } else {
            skip_dedup::ScanCapForm::Initial
        },
    }
}

/// One maps snapshot per swept pid (empty when unavailable).
pub(crate) type SweepSnapshots = Vec<(u32, Vec<MapEntry>)>;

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

/// The dedup identity of a scan gap: subject plus reason shape (the
/// exact text for non-enrolled reasons). `record_object_skips` and
/// `merge_current` share this shape so a tombstone one writes the other
/// reads; a drift between the two would resurrect retired gaps.
pub(crate) fn scan_gap_key(skip: &Skipped) -> (String, String) {
    skip_dedup::skipped_dedup_key(&skip.subject, &skip.reason)
}

/// Folds the scan's own object-level losses into the plan's skip list, where
/// `Evidence::verdict` already turns any skip into `PARTIAL`. Deduplicated:
/// a `--cgroup` scans every process in the tree, and one provider ten of them
/// map is one loss, not ten lines of the same one.
pub(crate) fn record_object_skips(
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
        skip_dedup::object_skips_upsert(&mut plan.skipped, skip.clone());
    }
    plan.modules = modules;
}

impl Engine {}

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

/// Shared userspace allowance for ordinary discovery records (H5): pending
/// Engine records plus session-staged records plus the fresh records one
/// frame pulls — one allowance, so the staging FIFO capacity is its single
/// source. Terminal-authority batches stay outside this in-Engine bound so
/// terminal completion can never deadlock behind it; the full cross-owner
/// credit audit (including pause-held records) needs the coordinator-owned
/// credit module outside this slice's lease.
pub(crate) const DISCOVERY_HELD_CAP: usize = crate::attach::DiscoveryStage::CAPACITY;

const DISCOVERY_DRAIN_BACKLOG_REASON: &str =
    "the live discovery drain stopped at its work quantum with records still queued";
const DISCOVERY_CAPACITY_BLOCKED_REASON: &str =
    "the live discovery drain stopped at the shared storage allowance with records still unread";
const TERMINAL_DRAIN_RETRY_REASON: &str = "the post-detach private discovery drain failed; the exact terminal batch remains \
     tombstoned for retry";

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

/// Outcome of heap-wrapper export lowering: an admitted module, or an
/// explicit refusal the caller publishes as live loss. Refusals degrade
/// confidence — they never claim the table is absent.
enum HeapLowerOutcome {
    Admitted(ScannedModule, bool),
    Refused(&'static str),
    Unowned(ScannedTable, bool),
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

fn lose_unperformed_dynamic_work(timings: &mut CausalTimings, work: &[DynamicExportWork]) {
    for work in work {
        if !work.already_attached
            && let Some(module) = &work.module
        {
            timings.lose(module);
        }
    }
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

#[derive(Debug, PartialEq, Eq)]
enum GenerationMutation<T> {
    PrecheckFailed,
    Committed(T),
    PostcheckFailed(T),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnedLoaderPrearmOutcome {
    Armed,
    Unavailable,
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

/// A record's identity within one batch: who produced it, when, and what.
fn held_record_key(record: &DiscoveryRecord) -> (u64, u64, u8) {
    (record.pid_tgid, record.hook_ts_ns, record.kind)
}

/// Whether a loader record may witness a new mapping for the exit-rescan
/// account: every loader state but RT_DELETE (a deletion maps nothing;
/// RT_ADD precedes the mapping, RT_CONSISTENT follows it, and an
/// unreadable state proves neither).
fn loader_record_may_map(record: &DiscoveryRecord) -> bool {
    const RT_DELETE: u32 = 2;
    record.kind == DISCOVERY_KIND_LOADER && record.announced_count != RT_DELETE
}

fn unmatched_exec_requests_refresh(views: &[ProcessView], pid: u32) -> bool {
    !views.iter().any(|view| view.pid() == pid)
}

fn retirement_ready(cause: RetirementCause, view: &ProcessView) -> Result<bool, String> {
    retirement_ready_with(cause, || view.original_exited())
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
        /// Scripted DISCOVERY ring-drain mirror: items taken off the
        /// scripted ring so far, malformed ones included. Advanced by
        /// `discovery_dequeue` on every ring item and by
        /// `stage_discovery` on every staged item (a staged pop is
        /// already counted, like production). Default 0.
        pub(crate) consumed: u64,
        /// The scripted `consumed` value at the last truly-empty read,
        /// recorded by `discovery_dequeue` on every `Ok(None)`: a
        /// scripted `None` is always truly empty (the script is the
        /// whole ring; busy heads are covered on the real drain by
        /// L5). Tests overwrite it to pose each refusal variant
        /// (`None` for never-drained, a stale value for
        /// consumed-since-drain). Default `None`, so `default()`
        /// sits at `NeverDrained`.
        pub(crate) drained_at: Option<u64>,
        /// Test override: pose a session whose DISCOVERY consumer was
        /// never created, so `discovery_ring_state` reports `None`
        /// (the `NoConsumer` refusal) instead of the counters above.
        /// Default false: the scripted consumer exists.
        pub(crate) discovery_consumer_absent: bool,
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
            // A staged pop is already consumed (counted when staged,
            // like production's direct FIFO pop): no second count.
            if let Some(item) = self.staged.pop_front() {
                return Ok(Some(item));
            }
            let next = self.dequeues.pop_front().unwrap_or(Ok(None));
            if matches!(next, Ok(Some(_))) {
                self.consumed = self.consumed.saturating_add(1);
            } else if matches!(next, Ok(None)) {
                self.drained_at = Some(self.consumed);
            }
            next
        }

        fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState> {
            if self.discovery_consumer_absent {
                return None;
            }
            Some(crate::attach::DiscoveryRingState {
                consumed: self.consumed,
                drained_at: self.drained_at,
                staged: self.staged.len(),
            })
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
                        // Production stages through the drain's
                        // `dequeue`, so a staged-but-unapplied item is
                        // already consumed; mirror that here.
                        self.consumed = self.consumed.saturating_add(1);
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
mod unmatched_module_projection_tests;
