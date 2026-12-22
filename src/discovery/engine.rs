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
#[cfg(test)]
use p11scope_manifest::manifest::WalkOutcome;
use p11scope_manifest::manifest::{
    Acquisition, Manifest, Resolution, SCHEMA, SelectionAcquisition, SelectionAuthority,
    SelectionNameClass, SelectionRequest, SelectionVersionClass, SurfaceSource,
};
use p11scope_manifest::maps::{Device, MapEntry, MapIndex, MappedPath, ObjectKey, Resolved};
use pkcs11_module::{LinuxLayout, read_function_pointer};
use scopekit_elf::{ElfAbi, ElfSnapshot, read_bounded_interpreter};
use scopekit_identity::file::probe::{
    KernelSelfMappingProbe, SelfMappedFallback, SelfMappingProbe,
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

#[cfg(test)]
use self::loader::loader_arm;
use self::loader::loader_arm::*;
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
#[cfg(test)]
pub(crate) use self::loader::PinProbeAnswer;
use self::newcomer::*;
use self::pid_class::*;

pub(crate) use self::apply_outcome::*;
use self::batch_work::*;
pub(crate) use self::candidate::*;
use self::collected_graph::*;
use self::decoded_occurrence::*;
pub(crate) use self::deep_scan::*;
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
