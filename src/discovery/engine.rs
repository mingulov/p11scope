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
    InstalledPinsBacking, ManifestPinError, ManifestPinning, ManifestStaleReason,
    NoteRepresentation, Pin, PinnedConservativeCursor, PinnedObjectId, PinnedObjects,
    PinnedTimingKey, PrearmPinnedInput, ReconciledModule, RetainedScannedInputs,
    RetiredFileHandoff, ScannedInputMeasure, ScannedRebindCursor, StaleManifestObject, WaitCause,
    bind_scanned_modules, bind_scanned_modules_strict, bind_scanned_modules_strict_gated,
    canonicalize_scanned_overlays, open_view_executable_cached, open_view_rooted_object_cached,
    opened_file_matches_maps, pin_manifest_objects_deferred_in_views_with_budget_and_filing,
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
    CaptureWorkBudget, LoaderElfFacts, LoaderFactsKey, NO_TABLE_FOUND_MARKER, ObjectExports,
    ScanLimits, ScanOutcome, ScanRequest, ScannedEntry, ScannedInterface, ScannedModule,
    ScannedTable, Skipped, decode_exact_table, decode_observed_words, decoded_table_addresses,
    exact_legacy_prefix_bytes, exact_table_addresses_n, exact_table_bytes, export_agreement,
    index_maps_or_refuse, is_provider_mapping, no_table_found_reason, published_walk,
    read_elf_snapshot, scan_process_view, scan_process_view_examined,
    scan_process_view_without_memory, scan_skip_truncates, table_evidence_score,
    table_has_only_opaque_interfaces, table_linkage, target_layout,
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
#[cfg(test)]
use p11scope_manifest::manifest::WalkOutcome;
use p11scope_manifest::manifest::{
    Acquisition, Manifest, Resolution, SCHEMA, SelectionAcquisition, SelectionAuthority,
    SelectionNameClass, SelectionRequest, SelectionVersionClass, SurfaceSource,
};
use pkcs11_module::{LinuxLayout, read_function_pointer};
use scopekit_elf::{ElfAbi, ElfSnapshot, read_bounded_interpreter};
use scopekit_identity::file::probe::{
    KernelSelfMappingProbe, SelfMappedFallback, SelfMappingProbe,
};
use scopekit_procfs::maps::{Device, MapEntry, MapIndex, MappedPath, ObjectKey, Resolved};
use scopekit_procfs::maps_read::{
    MapsReadBuffers, MapsReadLimits, read_maps_or_refuse, read_maps_or_refuse_with_buffers,
};
use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(test)]
use std::fs::File;
use std::num::NonZeroU64;
use std::os::fd::AsRawFd as _;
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

mod apply_outcome;
mod batch_work;
mod candidate;
mod candidate_order;
mod collected_graph;
mod decoded_occurrence;
mod deep_scan;
mod discovery_evidence;
mod drain_outcome;
mod loader_scan_key;
mod manifest_files;
mod manifest_selection;
mod maps_sweep;
mod pin_omission;
mod process_select;
mod publication_lower;
mod record_outcome;
mod scan_budget;
mod scan_scope;
mod selection_table;
mod tail_deferral;
mod teardown_budget;
mod terminal_batch;
mod trace_ticket;

// Owners of one component of the engine state each.
#[cfg(test)]
mod apply_knobs;
mod attach_debt;
mod exit_taps;
mod expected_exit;
mod frame;
mod handles;
mod inv_tick;
mod newcomer;
mod pid_class;
mod prearm_watch;
mod publish;
mod turnover;
mod view_ids;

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

pub(crate) use self::attach_debt::SkipOrigin;
use self::expected_exit::*;
use self::newcomer::*;
use self::pid_class::*;

pub(crate) use self::apply_outcome::*;
use self::attach_debt::{
    BlockedHookIdentity, BlockedPublisherIdentity, BlockedStaticTarget, ExportKind, ExportPass,
    StoredSeed,
};
use self::batch_work::*;
pub(crate) use self::candidate::*;
pub(crate) use self::candidate_order::{ScanPreference, select_scan_candidates};
use self::collected_graph::*;
use self::decoded_occurrence::*;
use self::deep_scan::*;
use self::discovery_evidence::*;
pub(crate) use self::drain_outcome::*;
pub(crate) use self::loader_scan_key::*;
pub(crate) use self::manifest_files::*;
pub(crate) use self::manifest_selection::*;
pub(crate) use self::maps_sweep::*;
use self::pin_omission::*;
pub(crate) use self::process_select::*;
pub(crate) use self::publication_lower::*;
use self::record_outcome::*;
pub(crate) use self::scan_budget::*;
pub(crate) use self::scan_scope::*;
use self::selection_table::*;
use self::tail_deferral::*;
pub(crate) use self::teardown_budget::*;
pub(crate) use self::terminal_batch::*;
pub(crate) use self::trace_ticket::*;

use crate::attach::detailed_identity::{
    CgroupAction, ProofSession, SeedId, TraceCandidateBody, TraceIo, TraceProofUnknown,
    TraceServiceProgress, TraceWorkError, VerifiedTraceSeed,
};

/// One graph credit's leaf budget (system scale): a cursor phase spends up
/// to this many leaf units per credit. Native calls stay `work = 1`.
pub(crate) const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize;

#[cfg(test)]
use self::apply_knobs::ApplyTestKnobs;
use self::attach_debt::AttachDebtState;
use self::exit_taps::ExitTapState;
use self::frame::FrameState;
use self::handles::HandleState;
use self::inv_tick::TickState;
use self::prearm_watch::EnginePrearmState;
use self::publish::PublishState;
use self::turnover::TurnoverState;
use self::view_ids::ViewNumbers;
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
    trace: TraceState,
    modules: Vec<ReconciledModule>,
    manifests: Vec<Manifest>,
    manifest_ordinals: Vec<u32>,
    counters: DiscoveryCounters,
    identity_mismatches: usize,
    scan_inputs: BTreeMap<ProcessViewId, ScanInput>,
    manifest_inputs: Vec<ManifestInput>,
    prearm_input: Option<PrearmInput>,
    handles: HandleState,
    learn: LearnState,
    carried: CarriedState,
    publish: PublishState,
    owned_watch: OwnedWatchState,
    /// Fresh live tables the per-module live allowance dropped
    /// (counted overflow with a named live-loss gap, never silent).
    /// Realistic runs never touch it (~1 live table per module).
    merge_live_tables_dropped: u64,
    tick: TickState,
    /// Run-tree first-map stop service state (`member_stop`): members
    /// stopped at their first map of an uncleared executable file.
    member_stops: member_stop::MemberStopState,
    prearm_watch: EnginePrearmState,
    cgroup: EngineCgroupState,
    /// Cumulative discovery-noise counts across every reported-and-cleared
    /// accumulator (initial discovery, stale-view flushes, live capture):
    /// each clear site merges first, so the report's retry breakdown stays
    /// complete after the live accumulator is dropped. First samples are
    /// retained in memory only and never serialized.
    noise_totals: DiscoveryNoiseAggregator,
    budget: CaptureWorkBudget,
    inventory: Option<inventory::InventoryState>,
    view_ids: ViewNumbers,
    turnover: TurnoverState,
    loader_registry: LoaderRegistry,
    owned_initial_exec: Option<OwnedInitialExec>,
    /// The owned run child's PID once `start_owned_session` binds this
    /// engine to an owned run. Under the run-tree cgroup scope every
    /// member view arms its loader (E1), so the pause follows the
    /// direct target's exec chain as it did when runs were exact-PID
    /// captures and short-lived descendants catch first use. Scopes
    /// the run does not own keep exploration.
    owned_run_pid: Option<u32>,
    terminal: TerminalState,
    pending_discovery_records: Vec<QueuedDiscoveryRecord>,
    graph: GraphState,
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
    #[cfg(test)]
    apply_knobs: ApplyTestKnobs,
    /// Set while a pause cycle applies its batch (the owned child stopped).
    pause_owned_batch: bool,
    pressure: PressureState,
    frame: FrameState,
    leader_exit: LeaderExitState,
    retire: RetireState,
    loader: LoaderState,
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
    malformed_discovery: u64,
    /// Every refresh intent, owned by admission owner 3 (serials,
    /// relief, completion and reclaim decide there; this engine only
    /// files the disclosure the queue returns).
    refresh_queue: RefreshQueue,
    scheduler: DiscoveryScheduler,
    timings: CausalTimings,
    physical_gap: crate::attach::PhysicalGapSummary,
    continuity_deferred: bool,
    /// Per-stage wall-time accumulation (Phase 2): scan, pin, bind, plan,
    /// merge, projection, attach, plus the terminal cleanup overhead. The
    /// run loop merges these into its own drain/cleanup spans at snapshot.
    stage_timings: crate::timing::StageTimings,
    newcomer: NewcomerState,
    /// Proc root the kernel-thread classifier reads (`/proc` in
    /// production; tests point it at a fixture dir).
    proc_root: PathBuf,
    pid_class: PidClassCache,
    discovery_truncated: u64,
    getter: GetterState,
    // Original custody and exact Session endpoint proof survive only the
    // existing bounded conservative retirement/replay transaction.
    expected_exit: ExpectedExitState,
    // Kernel lifecycle timestamps only, bounded by pending retained views.
    // None means at least one pending EXIT has unknown ordering.
    /// Views with a matched EXEC whose PID-bound static links may be dead
    /// while still recorded as attached. At most one marker per retained
    /// view: the next refresh rearms even an unchanged plan, ordinary-delta
    /// churn or a completed rearm clears it, and view removal prunes it.
    exec_rearm_views: BTreeMap<ProcessViewId, Option<u64>>,
    /// Handed-back run-tree survivors measured at run end. Run-lane only;
    /// annotation beside the paired `run process tree` skip, which carries
    /// the verdict.
    run_tree_handed_back: u64,
    /// Multi-group rebuild windows this capture published: one per rebuilt
    /// group per rebuild transaction. Ungated by scope — a rebuild blinds
    /// its members wherever the capture runs.
    multi_rebuild_gaps: u64,
    // Both ledgers are capture-local and bounded by the process-view ceiling;
    // only the scalar crosses the render boundary.
    /// Extensive-mode executable dependency hints (6.14 Option B):
    /// capture-local exe stash, scan-learned paths, and hint counts.
    /// Disabled unless the operator armed `--track-short-lived`.
    extensive: elf_needed::ExtensiveState,
    /// 7.10b (run-tree): the owned direct-child pid for `run`, when
    /// this engine drives an owned capture. `Some` forces the PID
    /// target-exec consumer even under a generation-admitting scope
    /// (the run cgroup); `None` for profile/trace captures.
    extensive_owned: Option<u32>,
    selection: SelectionState,
    attach_debt: AttachDebtState,
    resume_arm: ResumeArmLedger,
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
    taps: ExitTapState,
}

/// `DecodedOccurrence::Target` keeps the owned key's equality and order:
/// a borrowed and an owned name, and two separately built shared identities
/// for one object, are one occurrence; the set orders like the owned tuple.
#[cfg(test)]
mod decoded_occurrence_key_tests;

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

impl Engine {}

impl Engine {}

impl Engine {}

impl Engine {}

impl Engine {}

/// The unprivileged stand-in for the loaded `Session` at the discovery seam.
/// Only the dequeue script, the producer counter snapshot, the link-mutation
/// scripts, and the dynamic detach outcome are programmable; every other method
/// is inert so a test can never mistake adapter behavior for Engine behavior.
#[cfg(test)]
pub(crate) mod session_fixture;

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
mod reexec_diagnostic_evaluation_tests;

#[cfg(test)]
mod backlog_transfer_tests;

#[cfg(test)]
mod view_log_tests;

#[cfg(test)]
mod missing_named_process_tests;

/// O-Module wiring: projection stamps the `--module` inputs that
/// matched nothing onto discovery evidence. Lives here — not in
/// `engine_tests.rs`, which a sibling lane owns — beside the other
/// inline projection tests.
#[cfg(test)]
mod unmatched_module_projection_tests;
