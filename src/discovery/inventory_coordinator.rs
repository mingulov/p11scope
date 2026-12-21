//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
    EdgeFoldFacts, EdgeRecord, ExeIdentity, ExeResolution, ImageAuthority, MappingState, ModuleId,
    ModuleInfo, ModuleKey, PendingCountOutcome, PendingRejection, ProcessSource, RegistryGap,
    RegistryLimits, ScopedOwnerProof, TERMINAL_GAP_RESERVE, UnboundExe, UnboundImage,
    UnknownReason, UseCoverage,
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
    CgroupAdmissionPermit, CgroupCollectRequest, CgroupCollection, CgroupFence,
    OPERATOR_STOP_PARTIAL_SCAN_GAP_SUBJECT, ScopedCollectionOutcome, SharedCollectionWork,
};
use crate::inventory_diagnostics::{
    Decision as DiagnosticDecision, DiagnosticConfig, DiagnosticKind, DiagnosticOutcome,
    DiagnosticReason, DiagnosticRecord, Eligibility, FinishedDiagnostics, InitError, NativePairKey,
    ReadOrigin, Recorder,
};
use crate::inventory_semantics::{AttestedSemanticLane, AttestedSubset, SemanticBatch};
use crate::process::PidPin;
use crate::scope::inventory_cgroup::{CgroupWalkLimits, CgroupWalkState, CollectionControl};
use p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
use p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT_MAPPINGS;
use p11scope_ebpf_common::inventory_callers::CallerEvidence;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[path = "inventory_count_eligibility.rs"]
mod count_eligibility;
use count_eligibility::{
    CountOwnership, CurrentCandidates, OwnershipEpoch, OwnershipScan, ReceiptDisposition,
    ReceiptView, ReceiptWork, RecoveryWorkBudget, RevocationCause,
};

#[path = "inventory_coordinator/leader_exit.rs"]
mod leader_exit;
#[path = "inventory_coordinator/metadata.rs"]
mod metadata;
#[path = "inventory_coordinator/semantics.rs"]
pub(crate) mod semantics;

#[path = "inventory_coordinator/admission.rs"]
mod admission;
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
use self::info::*;
pub(crate) use self::joint_publication::*;
use self::leader_exit::*;
pub(crate) use self::native_owner::*;
pub(crate) use self::native_witness::*;
pub(crate) use self::newcomers::*;
pub(crate) use self::prearm_watch::*;
pub(crate) use self::publication::*;
pub(crate) use self::scan_pass::*;
#[cfg(test)]
use self::setup::*;
pub(crate) use self::staged_disposal::*;
use self::successor::*;

/// The coordinator: an Inventory-policy engine, the caller adapter, and
/// the caller registry behind one batch boundary, plus the attach set the
/// catalog's Inventory lowering feeds every pass.
pub(crate) struct InventoryCoordinator<Source: ProcessSource> {
    engine: Engine,
    /// Whether the last collected-Finish service call progressed the
    /// Engine. The Joint discovery loop reads it to distinguish graph
    /// progress without records from an idle credit.
    collected_finish_progressed: bool,
    /// Promotion Finish (OD-11): drain and discard instead of servicing the
    /// shared Engine. Set for exactly one coordinator before its Finish.
    promotion_finish: bool,
    /// Records discarded by the promotion route (diagnostics).
    promotion_records_discarded: u64,
    /// A0 memory-line cadence: first line at 60 s, then every 60 s.
    memory_cadence: crate::memory_counters::MemoryCadence,
    /// A0 floor row: the observer's own RSS sampled once at
    /// coordinator construction (the discovery-baseline proxy A1
    /// refines against smaps).
    memory_baseline_rss_kb: Option<u64>,
    /// Joint-seal outcomes by progress kind (diagnostics, disclosed
    /// beside the stop line while stage timings are requested).
    seal_diagnosis: semantics::SealDiagnosis,
    /// Audit voids already disclosed as counted scope gaps, per
    /// audit-void sub-cause in `AUDIT_VOID_GAPS` order (scope round):
    /// the drain notes one gap per void above this baseline, so
    /// retries and owner replacement neither repeat nor lose a void.
    audit_voids_disclosed: [u64; 7],
    /// The last lane-release snapshot of the retained EVENTS
    /// decoder's malformed total (`None` means unknown: never
    /// snapshotted, or the released lane had no readable drain).
    /// The verbose tails fall back to it once the healthy
    /// wound-down path has handed the live session away; each
    /// release overwrites, so the value always names the last
    /// released lane, never an earlier one.
    retained_decoder_malformed: Option<u64>,
    /// Calls into `service_collected_finish_records_with` (test count).
    #[cfg(test)]
    engine_collected_finish_calls: u64,
    /// Calls into `note_joint_watchdog_trip` (test count): the exit
    /// hold's two trip arms are pinned through it.
    #[cfg(test)]
    joint_watchdog_notes: u64,
    /// One-shot forced prepare refusal (test pose): arms one of the
    /// unposeable-triggers gates (duplicate association, capacity
    /// count/bytes overflow) so its variant, funnel field and
    /// terminal row pin end-to-end. Cleared when the gate fires.
    #[cfg(test)]
    test_force_prepare_refusal: Option<semantics::ForcePrepareRefusal>,
    /// Whether the run's first kept Joint hold error came from a typed
    /// no-progress overload trip (the finish or audit watchdog): the
    /// only Joint stop the terminal fold may degrade to counted gaps.
    joint_first_overload: bool,
    /// Semantic preparation remains independent of broad count admission.
    semantic_inputs: semantics::SemanticInputs,
    /// Whether a no-manifest scan seal will be attempted for this
    /// run (the driver's deferred-seal condition). The mint stash
    /// below retains a whole pass's aggregate pins, so it is only
    /// kept when an attempt will actually consume it: an ordinary
    /// inventory run must not retain pins for providers its broad
    /// admission never took (e.g. an uninitialized table's object).
    scan_mint_requested: bool,
    /// DEMO-4: the latest catalog lowering's reconciled scan
    /// modules and aggregate pins, stashed at absorb time for
    /// no-manifest scan-seal attempts (cloned by
    /// `prepare_scan_semantic_subset`; the next absorb replaces it).
    scan_mint_sources: Option<(
        Vec<crate::discovery::identity::ReconciledModule>,
        crate::discovery::identity::PinnedObjects,
    )>,
    /// Whether a scan was stashed since the settle last peeked. A pass
    /// whose scan failed or never reached the absorb leaves the older
    /// stash in place; it must never count as a new sighting.
    scan_mint_fresh: bool,
    /// The scan seal's admission for its start mints (see
    /// `set_scan_mint_admission`); `None` mints every complete provider.
    scan_mint_admission: Option<BTreeSet<crate::discovery::identity::PinnedContentKey>>,
    /// Admitted providers the last restricted start mint did not find
    /// (the file changed between the settle peek and the mint).
    scan_mint_missing: BTreeSet<crate::discovery::identity::PinnedContentKey>,
    /// Explicit count inputs enter the catalog's one plan before admission.
    count_manifests: Vec<PathBuf>,
    /// Whether `--key-operations` was requested for this run (text
    /// only: the snapshot distinguishes "requested but unavailable"
    /// from "off"). Set once at run setup; harnesses leave it false.
    key_operations_requested: bool,
    /// Whether `--key-sizes` was requested for this run (v0.8.0
    /// keymeta): the journal length programs load and link, the
    /// stash reserves fully, the Joint key-use reducer admits
    /// length evidence and the text renderer shows sizes. Set once
    /// at run setup beside `key_operations_requested`; harnesses
    /// leave it false.
    key_sizes_requested: bool,
    /// Whether `--provider-info` was requested for this run (text
    /// only: the snapshot distinguishes "requested but none
    /// observed" from "off"). Set once at run setup beside
    /// `key_operations_requested`; harnesses leave it false.
    provider_info_requested: bool,
    /// Retained `--prearm-module` pins (packet 6.13 round-2, F5): startup
    /// validation, pin and held-FD custody for supported auto/native
    /// Inventory capture. Proved offsets lower into the run's attach set
    /// through [`Self::absorb_prearm_plan`].
    prearm: Option<crate::discovery::identity::PrearmPinning>,
    /// The retained pre-arm pins' object/byte usage (packet 6.13 round-3,
    /// finding 3): manifests pin after pre-arm in inventory, so both the
    /// semantic and the count readers charge this usage against the one
    /// shared capture-level manifest+pre-arm budget.
    prearm_prior: (usize, u64),
    /// Pre-arm watch state: one watch per pre-armed object over its frozen
    /// declared proved set, armed from the lane's own attach receipts.
    /// Reuses `PrearmState`, never a forked machine.
    prearm_state: crate::prearm_module::PrearmState,
    /// The capture's scope start for pre-arm window bounds: the run start,
    /// never absorb time (which would understate the unobserved outer
    /// bound). Set by [`Self::absorb_prearm_plan`].
    prearm_scope_start_ns: Option<u64>,
    /// Declared pre-arm keys (prearm-pin id space) to the attach-set
    /// endpoint ids their absorb minted: how receipt stamps address
    /// watches. Populated by [`Self::absorb_prearm_plan`].
    prearm_endpoints: BTreeMap<crate::plan::AttachKey, EndpointId>,
    /// Endpoints whose plan slot names are all function-table hooks
    /// (the run's [`HookRegistry`]): a pair's first recorded entry
    /// through one of these is provably a setup call, never a counted
    /// call. Populated by [`Self::note_setup_endpoints`] at every plan
    /// absorb; a matched endpoint's membership follows its latest
    /// evidence, so a later ordinary alias removes a stale mark.
    /// Absent (unknown, unauthorized, or aliased names) means no
    /// setup evidence: counted entries are preserved.
    setup_endpoints: BTreeSet<EndpointId>,
    /// Frozen pre-arm stop boundary: set once, first wins, by
    /// `end_capture_coverage` (native lane) or `freeze_prearm_stop`
    /// (scan/no-lane path). `None` means not yet frozen (the terminal
    /// close uses its passed instant); `Some(bound)` is frozen, with a
    /// `None` bound meaning the stop instant is unknown (the blind tail
    /// is never backfilled).
    prearm_stop: Option<Option<u64>>,
    adapter: CallerAdapter<Source>,
    registry: CallerRegistry,
    attach_set: InventoryAttachSet,
    /// Keymeta Task 7 (spec §17.5): the INFO join, fed by the
    /// session drain (decoded records with resolved module, caller
    /// and instance) and the attach-side gaps.
    info_join: crate::inventory_provider_info::InfoJoin,
    /// This pass's attach-decision notes for the verbose per-pass
    /// lines: replaced by every absorb, read by the progress
    /// renderer. Empty passes (and old runs) render no lines.
    last_pass_decisions: DecisionLog,
    /// Endpoints and objects the attach set added since the capture facade
    /// last took them. Bounded by the endpoint budget: every endpoint
    /// enters exactly once.
    pending_targets: TargetDelta,
    /// Keymeta Task 7 (spec §17.4): retained endpoints whose INFO
    /// kind a later pass revoked. Their rows are rejected at ingest
    /// (the alias gap was already counted at revocation). Bounded by
    /// the endpoint budget; entries never leave.
    info_revoked: BTreeSet<u32>,
    /// Keymeta Task 7 (spec §17.5): pair-uniqueness probes for INFO
    /// attribution (work pin: at most one per decoded row that needs
    /// a lookup — token/mechanism rows with a bound caller;
    /// provider and unavailable rows probe nothing).
    info_attribution_probes: u64,
    /// Keymeta Task 7 (spec §17.4): saturating run totals of the
    /// six INFO evidence cells, reported once per nonzero category
    /// at the terminal cut — through the terminal gap headroom, so
    /// a saturated generic log never loses them.
    info_evidence_totals: [u64; 6],
    /// Keymeta Task 7 (spec §17.5): the stop already disclosed its
    /// queued-but-unfolded departed INFO folds, once per run.
    info_fold_deferred_disclosed: bool,
    /// Keymeta Task 7 (spec §17.4): the last INFO quantum's cut
    /// outcome, carried independently of terminal eligibility so
    /// an unsettled stop still discloses its cut and run totals.
    info_last_cut: Option<InfoCutOutcome>,
    /// Keymeta Task 7 (spec §17.4): whether any INFO quantum this
    /// run observed anything — sticky, so an expired final quantum
    /// with no fresh readings never erases an earlier observation
    /// from the terminal cut. Quiet runs (P0 included) stay false.
    info_observed_any: bool,
    /// Keymeta Task 7 (spec §17.4): the terminal INFO cut and run
    /// totals already staged, once per run.
    info_cut_disclosed: bool,
    /// Keymeta Task 7 (spec §17.4): the last INFO quantum arrived as
    /// a terminal batch, so its classification is handled even when
    /// it stages no rows (a healthy settled cut stays quiet through
    /// Finish instead of relabelling as unsettled). Finish falls back
    /// only when the last cut was provisional.
    info_last_cut_terminal: bool,
    /// Whether the terminal/stop-time gap phase has flipped (mirrors
    /// the registry's phase for INFO's own headroom budget).
    terminal_phase_entered: bool,
    /// Stop-time per-quantum INFO evidence rows staged since the
    /// phase flipped: capped so the terminal aggregates keep their
    /// reserved headroom slots (the deltas still accumulate into
    /// the run totals, which the cut reports).
    info_stop_evidence_rows: usize,
    /// What the capture facade's receipts say per endpoint, once native
    /// capture runs (Task 6 C3); `None` in the scan lane.
    capture: Option<CaptureCoverage>,
    /// Per-module attach-deferral fold inputs (`None`: endpoints no
    /// module claims), accumulated as receipts stage deferral gaps and
    /// consumed once by the stop-time fold. Bounded: one entry per
    /// module with a deferral, one id per deferred endpoint.
    deferral_folds: BTreeMap<Option<AttachModuleKey>, DeferralFold>,
    /// Union of every fold's deferred ids, maintained with each insert
    /// and cleared with the stop-time take: the stop-backlog drain's
    /// already-folded probe is one indexed lookup, never a scan over
    /// the folds. Bounded like the folds themselves.
    folded_deferral_ids: BTreeSet<EndpointId>,
    /// Stop-backlog endpoint ids awaiting the fold, stashed by the
    /// terminal note and drained [`STOP_BACKLOG_IDS_PER_DRAIN`] per
    /// call (popped from the end; fold order is irrelevant — folds are
    /// sets). Bounded by the endpoint demand; empty except between the
    /// note and the completed drain.
    stop_backlog_pending: Vec<EndpointId>,
    /// The last coverage projection's inputs per edge, for the stop
    /// replay: every [`Self::stage_capture_coverage`] call records its
    /// edge here (last projection wins). The stop replays them with the
    /// final receipt state before freezing watches — without that, an
    /// edge the final extend fully attaches would read `not_attached`,
    /// because the last apply projects before that extend runs.
    /// Bounded by the edge count; drained at stop.
    stop_reprojection: BTreeMap<(CallerId, ModuleKey), (AttachModuleKey, Option<AttachVerdict>)>,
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
    joint_publication: Option<PendingJointPublication>,
    /// Marked S1-only subjects this run (diagnostics): every staging
    /// mark that committed, for marks-per-audit with
    /// [`Self::joint_subject_audits`]. Saturating; instrumentation
    /// only, never authority.
    joint_subject_marks: u64,
    /// Ingested-quantum audits this run (diagnostics): every
    /// [`Self::audit_ingested_quantum`] call. Saturating.
    joint_subject_audits: u64,
    /// Audit refusals before the first running re-arm (diagnostics):
    /// every refused [`Self::audit_ingested_quantum`] call while no
    /// re-arm had happened yet. Saturating.
    joint_subject_refusals_before_rearm: u64,
    /// Audit refusals after the first running re-arm (diagnostics).
    /// Saturating.
    joint_subject_refusals_after_rearm: u64,
    /// A running re-arm happened this run (diagnostics): splits the
    /// refusal counters above, so a soak can tell whether re-arms
    /// make later refusals more likely.
    joint_first_rearm_seen: bool,
    /// Birth-funnel silent drops this run (diagnostics): every
    /// sighting offer dropped at a gate that names no per-birth gap,
    /// by gate. Offers formed minus births installed must equal
    /// these plus birth-gap recordings. Saturating; instrumentation
    /// only, never authority.
    joint_birth_funnel: semantics::JointBirthFunnel,
    /// Births installed this run (diagnostics): the association's
    /// installed dispositions accumulated. Saturating.
    joint_births_installed: u64,
    /// Consecutive declined deferred-birth re-offers per observed
    /// (image, file) key, as `(task_cookie, exec_id, file_slot)`:
    /// a protected feed reaching MAX_BIRTH_DECLINES_PER_KEY (joint
    /// birth module) never recovers on re-arm retries (the joint
    /// wedge), so the lane evicts it like a stranded row when
    /// eviction is structurally safe. Cleared when the key installs
    /// (an evict that never installs fails fast to final exhausted
    /// instead of re-earning grace). Only registered keys decline
    /// (protection needs a record), so entries accrue only for
    /// declining registered keys — bounded by the records limit,
    /// tiny in practice (wedge callers). u32 (fix2): the streak
    /// ordinals the ttl_exhausted row, so u8 saturated at 255 and
    /// coalesced every later row of a forever wedge; u32 keeps rows
    /// fresh past any run (saturation at 2^32-1 passes is
    /// unreachable: one streak increment per Births pass).
    birth_decline_streak: HashMap<(u64, u64, u32), u32>,
    /// Deferred birth re-offers the Births tail has not executed
    /// yet, in decision order: each pass executes a bounded share
    /// (see [`semantics::BIRTHS_TAIL_UNITS_PER_PASS`]). Bounded by
    /// the pending cap; past it a re-offer lands its original
    /// refusal final, exactly like a lane that cannot re-offer.
    births_reoffer_queue: VecDeque<semantics::BirthReoffer>,
    /// The last Births tail pass's typed accounting (tests read it
    /// instead of log text).
    #[cfg(test)]
    last_births_tail: Option<semantics::BirthsTailPass>,
    /// Consecutive-pass Births loss-window tracker (r17): every
    /// unattributed stretch lands timestamped typed rows (cadence +
    /// flush), never coalesced repeats alone.
    joint_loss_window: semantics::JointLossWindow,
    #[cfg(test)]
    refuse_joint_finish_publication_once: bool,
    /// Optional hints retain only their own identity-qualified source state.
    /// They do not supply Inventory, H0 or Detailed admission authority.
    caller_metadata: Option<crate::caller_metadata::runtime::job::MetadataLane>,
    /// Detailed domains whose semantic authority ended permanently
    /// (cut/writeback/counter failure): new batches refuse, broad
    /// Inventory continues.
    refused_semantic_domains: HashSet<NativeDomainId>,
    /// Pending physical adjudication (H3 Task 3): one marker per live
    /// caller whose unscanned placeholder waits for the commit tail.
    /// Bounded by the caller budget; drained every commit.
    pending_adjudication: BTreeMap<CallerId, u32>,
    /// Callers with genuine physical uncertainty this publication
    /// (unscanned members, incomplete absences): the tail-gap source.
    tail_uncertain: BTreeSet<CallerId>,
    /// Callers with complete same-custody caller/provider/full-image
    /// proof this publication: the suppression source.
    complete_scanned: BTreeSet<CallerId>,
    /// Latest observed exec per Detailed ticket: H0-association proof
    /// for gap minting, keyed conservatively for refusal.
    proven_images: HashMap<(NativeDomainId, u64), u64>,
    /// Latest EXEC exe identity per domain-tagged ticket: the join
    /// table for unidentified caller images. Never keyed by bare
    /// PID; bounded, latest wins on re-exec.
    exec_exe: HashMap<DomainCookie, StashedExec>,
    exec_exe_cap: usize,
    /// EXEC records shed past the stash cap (sticky): the shed
    /// record may be an image's EXEC, so the domain latches loss.
    exec_exe_shed: u64,
    /// EXEC stashes pruned after their process departed, bounded, each
    /// with its prune instant: a later row for the image reads
    /// `exec_record_lost` (the record existed and the observer
    /// discarded it), never `no_exec_record`. Past the bound the
    /// domain latches loss and `exec_pruned_overflow` counts it. A
    /// completed gap-free sweep expires only the tombstones pruned
    /// before the sweep began (no older row can still arrive; a sweep
    /// with gaps proves nothing).
    exec_pruned: HashMap<DomainCookie, u64>,
    exec_pruned_cap: usize,
    exec_pruned_overflow: u64,
    /// Domains with EXEC evidence loss (binder loss or stash shed):
    /// their still-unjoined images read `exec_record_lost`.
    exec_loss_domains: HashSet<NativeDomainId>,
    /// Userspace executable resolution (system-index cache).
    exe_resolver: ExeResolver,
    /// Scan-learned exe-probe answers by caller path, pair or
    /// refusal: each distinct path probes once per capture, so
    /// backfills and staging batches rebuild the learned map without
    /// re-probing. Bounded; a full cache stops retaining.
    exe_probe_cache: HashMap<String, Option<(u64, u64)>>,
    /// Cached observer-timems boottime gate for live-process reads
    /// (the observer's time namespace never changes mid-process).
    timens_boottime_ok: Option<bool>,
    /// The latest known count per witnessed pair (C7 C4): first-sight
    /// and refresh counts merge here (the maximum wins, with its
    /// observing read) and stage to the edge once the pair binds. One
    /// entry per CALLER_USE row at most.
    pair_counts: HashMap<PairKey, HeldPairCount>,
    /// Decided pairs (C7 C4): bound pairs stage their counts to one
    /// edge, dropped pairs (binder-unbound, ambiguous, or edgeless)
    /// never publish — DR-C51-PREADMIT stays out. One entry per
    /// decided row at most. Departed dropped rows move to
    /// `pair_dropped_tombstones` once their base is older than the
    /// grace, keeping the exact base for a late revival.
    pair_targets: HashMap<PairKey, PairTarget>,
    /// Dropped pair bases pruned out of `pair_targets`, bounded. A late
    /// row for one of these pairs still rebases past this exact base,
    /// so pruning never double-counts it. Past the bound a due row is
    /// folded into `pair_dropped_totals` and `pair_prune_overflow`
    /// counts it once, so neither the map nor the counters grow.
    /// Tombstones past the keep window drain on the same pass only
    /// for gone tasks whose base is past the window too (counted in
    /// the same overflow); a live task's tombstone stays for its
    /// late revival, and the stop-time domain finish stays as the
    /// backstop.
    pair_dropped_tombstones: HashMap<PairKey, PrunedPairBase>,
    /// Cap-folded dropped pairs awaiting a possible revival, bounded
    /// by the tombstone bound: a revival past one of these files a
    /// disclosed gap instead of re-crediting. Gone-task folds evict
    /// first (a gone task cannot revive); a live eviction counts in
    /// `pair_fold_memory_overflow` and names the limit.
    pair_folded: HashMap<PairKey, FoldedPair>,
    /// Fold-loss latch per exact evicted pair: set when a live fold
    /// evicts past the bound. Only the evicted key's own
    /// revival-shaped staging with no fold memory files the
    /// fold-revival gap over the outer-bound window instead of
    /// re-crediting, then consumes the latch — a neighbor generation
    /// can neither take the gap nor burn it, so healthy keys stage
    /// normally. Capped at the prune bound; past the cap, evictions
    /// count on the class fallback below instead of growing this
    /// set. Cleared per domain at finish, like every other
    /// per-domain departed structure.
    pair_fold_lost: HashSet<PairKey>,
    /// Exact overflow tier for fold loss past the latch cap: keyed
    /// on the full evicted pair like the latch itself, capped at the
    /// same prune bound (reused, never raised). Only the recorded
    /// key's own revival consumes its unit; neighbors cannot take or
    /// burn it. Cleared per domain at finish.
    pair_fold_lost_overflow: HashSet<PairKey>,
    /// Fail-closed poison for fold loss past both exact tiers: a
    /// class here gaps every revival-shaped first staging without
    /// consuming anything, so uncertain pre-loss calls can never
    /// become positive attribution. Sticky until domain finish;
    /// bounded by the class key space, like the exact aggregate.
    pair_fold_lost_poisoned: HashSet<PairKeyClass>,
    /// Folded-key memory evictions past the bound (sticky,
    /// saturating; counted once). Window evictions are proven live;
    /// unvisited ones leave presumed-live without a probe. Each one
    /// latches its evicted key above.
    pair_fold_memory_overflow: u64,
    /// Resume cursors for the two victim sweeps (tombstone
    /// eviction, folded-memory eviction): same
    /// `((stamp, pid), tie-skip)` rotation as the age drain, so a
    /// sweep that cannot finish in one pass resumes instead of
    /// re-scanning its head forever.
    pair_evict_cursor: Option<((u64, u32), usize)>,
    pair_fold_evict_cursor: Option<((u64, u32), usize)>,
    /// Exact aggregate of pruned dropped-pair bases per key class
    /// (domain and object): rows and saturating base total. Counts stay
    /// exact when the per-pair rows leave the map.
    pair_dropped_totals: HashMap<PairKeyClass, DroppedPairTotal>,
    /// Dropped rows folded into `pair_dropped_totals` because the
    /// tombstone bound was full (sticky, saturating; counted once).
    pair_prune_overflow: u64,
    pair_prune_cap: usize,
    /// Resume position of the age-drain rotation: the last drain-order
    /// position visited (`(pruned_since, pid)`) plus how many entries
    /// at that position were consumed. `None` starts (or restarts)
    /// from the oldest. Expired tombstones past the per-pass visit
    /// bound wait for later passes instead of stalling this one.
    pair_drain_cursor: Option<((u64, u32), usize)>,
    /// Outstanding publication-time count placements (P3): each staged
    /// pending count's opaque handle back to its pair. Drained with the
    /// publication's decisions; one entry per staged pending count.
    pending_ids: HashMap<u64, PendingCountObservation>,
    placement_generations: HashMap<PairKey, Option<u64>>,
    count_ownership: CountOwnership,
    recoveries: HashMap<PairKey, PairRecovery>,
    recovery_order: Vec<PairKey>,
    recovery_cursor: usize,
    /// Pair targets examined by departed-caller folds (test count).
    #[cfg(test)]
    fold_pair_target_visits: u64,
    /// Pair recoveries examined by departed-caller folds (test count).
    #[cfg(test)]
    fold_pair_recovery_visits: u64,
    /// Recovery-order entries examined by order removals (test count;
    /// fold and servicing removals share it).
    #[cfg(test)]
    recovery_order_search_visits: u64,
    /// Caller edges touched while folding (test count): every
    /// per-edge pass of the commit counts, so the admitted preflight
    /// (one unit per edge) holds only when each edge folds once.
    #[cfg(test)]
    fold_edge_commit_visits: u64,
    /// Caller instances touched while folding (test count): every
    /// per-instance pass of the commit counts, so the admitted
    /// preflight (one unit per instance) holds only when each folds
    /// once.
    #[cfg(test)]
    fold_instance_commit_visits: u64,
    /// Pair targets dropped by caller folds (test count).
    #[cfg(test)]
    fold_pair_drop_visits: u64,
    /// Stranded pair recoveries settled by caller folds (test count).
    #[cfg(test)]
    fold_pair_settle_visits: u64,
    /// Departed identities inserted by caller folds (test count).
    #[cfg(test)]
    fold_commit_identity_inserts: u64,
    /// (Edge folds, instance folds) completed when each departed
    /// identity inserted, in insertion order (test timeline): the
    /// inserts ride inside the charged member traversal, so each
    /// mark precedes the traversal's end.
    #[cfg(test)]
    fold_identity_insert_marks: Vec<(u64, u64)>,
    /// Edges examined while sizing fold admission (test count): the
    /// stop-paced member pre-index, never a per-caller range scan.
    #[cfg(test)]
    fold_edge_sizing_visits: std::cell::Cell<u64>,
    /// Count-ownership summaries examined while sizing fold admission
    /// (test count): the stop-paced member pre-index.
    #[cfg(test)]
    fold_summary_sizing_visits: std::cell::Cell<u64>,
    /// Departed-identity count-map entries rebuilt outside the shared
    /// stop stride (test count): the paced derivation leaves this at
    /// zero — every per-caller count lands inside the stop-paced edge
    /// and instance scans, with no second pass over the touched map.
    #[cfg(test)]
    fold_identity_unpaced_writes: std::cell::Cell<u64>,
    /// Declared-layer matcher visits at the fold-planning call site
    /// (test count): every declaration, stat, comparison and ordered
    /// visit the coordinator's stride callback observes.
    #[cfg(test)]
    forwarding_match_visits: std::cell::Cell<u64>,
    /// The next pending-count handle (P3): minted in staging order.
    next_pending_id: u64,
    owners: BTreeMap<CallerId, ProcessViewId>,
    pending_owners: BTreeMap<u32, ProcessViewId>,
    /// Caller rows a published presentation has rendered; retirement of
    /// a proven-exited row waits until it has appeared at least once.
    rendered_callers: BTreeSet<CallerId>,
    /// Released pidfd custody awaiting its close: folds hand their
    /// pins here instead of dropping them, and the paced drain
    /// closes them one per stop check, at most one stride per fold
    /// credit (D5). A stop or a spent budget defers the remainder
    /// under coordinator custody for the next pass; the drain closes
    /// at least what each pass's folds release, so steady state piles
    /// nothing up. The terminal path
    /// moves the queue out before the drop (see
    /// [`Self::drain_pending_closes_for_exit`]), so a latched stop
    /// never leaves it to the teardown batch.
    pending_close_queue: Vec<Arc<PidPin>>,
    /// Pass transients (the catalog, the lowering) awaiting their drop
    /// on the long-lived reclaim worker; the handoff never waits (D3).
    pass_reclaim: crate::inventory::PassReclaim,
    /// Proven-exited caller rows retired into the counted aggregate
    /// (monotonic, saturating).
    retired_caller_rows: u64,
    /// Of those, rows that folded attributed calls (edges with
    /// entries or semantic claims). Each caller counts once no
    /// matter how many modules its edges folded into.
    retired_with_calls: u64,
    /// Joint-terminal contributions of folded callers, evaluated at
    /// the fold under the seated lane subset (which never changes
    /// afterwards): the never-admitted, refused-admission and
    /// without-joins terminal counts add these to the live rows so
    /// folding never silences them. Callers folded before any lane
    /// seated contribute nothing (disclosed).
    folded_terminal_missed: u64,
    folded_terminal_refused: u64,
    folded_terminal_without_joins: u64,
    /// Held exec handoffs (H6 slice 2): at most one per ended caller, keyed
    /// by it — no new unbounded table, one entry per retired caller
    /// reservation at most. Unscoped handoffs commit immediately; scoped
    /// ones wait for a fresh collection transaction.
    pending_successors: BTreeMap<CallerId, PendingExecSuccessor<Source::Pin>>,
    /// Leader exits already recorded as link loss (H6 slice 2): one entry
    /// per incarnation at most, never cleared (IDs never reuse).
    leader_link_loss_noted: BTreeSet<CallerId>,
    /// Kernel-stamped leader exits per proven incarnation (system
    /// scope, F7 clocks only): the earliest `LEADER_EXIT` hook for the
    /// pid at or after the instant the incarnation's leader was proven
    /// alive ([`CallerAdapter::leader_alive_ns`]). While that leader
    /// lived no other process could hold its tgid, and its own exit is
    /// the first leader exit of the tgid after that instant, so a row
    /// stamped inside `[alive, exit)` is that caller's. One entry per
    /// retained record at most; removed when its record folds.
    leader_exit_witness: HashMap<CallerId, u64>,
    /// The staging's holder-scan pool, reset at each staging entry:
    /// every per-PID holder inspection charges one unit against it.
    holder_pool: HolderScanBudget,
    /// Leader-exit hooks that did not fit their staging's pool, in
    /// arrival order, with the pids they gate and blind.
    deferred_hooks: DeferredExitHooks,
    pending_leader_exits: BTreeMap<CallerId, leader_exit::PendingLeaderExit<Source::Pin>>,
    leader_exit_cursor: Option<CallerId>,
    /// Whether BPF hook timestamps and observer admission stamps share
    /// a clock (F7): `bpf_ktime_get_ns` is never time-namespace
    /// offset, while the observer's `CLOCK_MONOTONIC` is. The stale
    /// exit guard only orders the two when this holds; otherwise exits
    /// record unfiltered and one gap says so. Read once per
    /// coordinator: the decision is immutable for the process.
    exit_clocks_comparable: bool,
    /// The unvalidated-clocks gap was already noted once.
    exit_clock_gap_noted: bool,
    /// COOKIE_CTL identity refusals latched from witness health (slice
    /// 1, issue 9): cumulative per capture, so the maximum stands. A
    /// nonzero count means caller images that never got an identity —
    /// the unidentified-caller count misses them.
    identity_unavailable_refused: u64,
    /// The identity ticket budget spent itself (sticky).
    identity_budget_exhausted: bool,
    /// Retirements already staged in the registry (H6 slice 2): held
    /// handoffs report the old incarnation at mint and again at commit;
    /// the second report binds owners without restaging the retirement.
    /// One entry per retired caller at most, never cleared.
    staged_retirements: BTreeSet<CallerId>,
    /// Coordinator stop (H6 slice 2): set once, never cleared. No new scan,
    /// attach, successor/name admission, or retry starts afterwards; staged
    /// facts still drain through `commit_batch`.
    stopped: bool,
    /// The operator's live signal counter (the run's `StopFlag` source):
    /// the departed-caller fold paces its planning strides against it,
    /// so a stop delivered mid-fold aborts the plan within one stride
    /// instead of waiting out whole-table scans. `None` (tests and
    /// stagings without a run) leaves the local `stopped` flag as the
    /// only source.
    stop_source: Option<Arc<AtomicUsize>>,
    /// Distinct (pid, producer task ticket) EXEC hooks that drained
    /// since the last completed scan pass (`apply_catalog` clears): the
    /// post-pass newcomers the terminal disclosure names. The ticket is
    /// the task identity: a re-exec keeps its ticket and counts once,
    /// while pid reuse mints a new task and counts again; a missing
    /// ticket (`None`) keys by pid alone. Arrival order, not hook
    /// stamps, so no clock comparison is needed. Cgroup scope never
    /// inserts (transaction coverage, not scan passes).
    post_pass_exec_newcomers: BTreeSet<(u32, Option<u64>)>,
    /// Per-pid (generation start-time, maps digest) from the last
    /// applied pass: the next collection's deep-scan skip priors.
    /// Replaced wholesale per applied pass (a pid the pass never saw
    /// carries no prior and scans); discarded passes record nothing.
    maps_prior: BTreeMap<u32, (Option<u64>, u64)>,
    /// Watch-feeding (admitted or partial) object groups from the last
    /// applied pass: prior catalog object index -> mapper pids. The next
    /// collection re-decodes one live stable member per group as its
    /// representative, so the group's object is pinned every pass and
    /// its stable peers confirm as maps matches without a flap.
    /// Dangling indices (impossible in production) file as per-pid
    /// singletons, failing toward never-skip. Replaced wholesale with
    /// the digests; discarded passes record nothing.
    mapper_groups_prior: BTreeMap<usize, BTreeSet<u32>>,
    /// Every task identity the latest applied pass enumerated: the
    /// terminal stop diff reports live tasks this never saw, so a
    /// starter that never execs cannot stay invisible. Each applied
    /// pass evicts tasks it no longer enumerates first (a departed
    /// pid can never re-verify, and a recycled pid reads fresh), so
    /// churn cannot grow this past the live enumeration; the cap
    /// below stays as the backstop and discarded passes record
    /// nothing.
    ever_enumerated: BTreeSet<(u32, Option<u64>)>,
    /// The terminal stop diff already disclosed: a repeated terminal
    /// call stays silent.
    stop_diff_done: bool,
    /// EXEC hooks for never-admitted pids, awaiting reconcile against
    /// scan examinations: each entry counts the consecutive completed
    /// passes that missed it. `apply_catalog` reconciles (admitted pids
    /// are covered and drop; examined pids were disclosed elsewhere and
    /// drop; two misses count the pid as short-lived and drop it); the
    /// terminal disclosure names what is left plus the accumulated
    /// count. Arrival order, not hook stamps, so no clock comparison is
    /// needed. Cgroup scope never inserts (transaction coverage, not
    /// scan passes).
    pending_exec_newcomers: BTreeMap<u32, u8>,
    /// Never-admitted exec newcomers no scan ever examined: short-lived
    /// programs that started and exited before any examination.
    /// Terminal-disclosed, then drained.
    short_lived_never_scanned: u64,
    /// EXEC arrivals dropped while the pending map was full:
    /// unreconciled, disclosed beside the confirmed count, then drained.
    short_lived_untracked: u64,
    /// The terminal never-admitted disclosure already ran: the count is
    /// computed from stop-time records, so a repeated terminal call must
    /// stay silent instead of staging the aggregate gap twice.
    reported_callers_never_admitted: bool,
    /// The terminal admitted-without-joins disclosure already ran:
    /// same stop-time rule as its never-admitted companion.
    reported_admitted_without_joins: bool,
    /// The terminal refused-admission disclosure already ran: same
    /// stop-time rule as its never-admitted companion.
    reported_callers_refused_admission: bool,
    /// At least one scan pass completed: the terminal disclosure reads
    /// against the last completed scan, never a zero-pass run.
    completed_scan_pass: bool,
    cgroup_fence: CgroupFence,
    pending_cgroup: Option<(CgroupCollection, u64)>,
    completed_cgroup: Option<CgroupCompletion>,
    /// File-derived scan facts carried between cgroup passes. Each entry
    /// keeps the opened file's identity and pin, so an unchanged file is
    /// not re-read on the next pass and a changed file is. Only the
    /// cgroup serial collector installs and takes this bundle; the other
    /// scopes keep their own budget lifetimes.
    cgroup_file_facts: crate::discovery::scan::RetainedFileFacts,
    /// The run's counted resume-history refusals, stashed from the
    /// bundle at every take and accepted return (see
    /// `stash_history_refusals`).
    history_refusals: u64,
    /// Accepted cgroup passes whose membership walk stopped on the
    /// shared work limit while decode cursors were unfinished (the
    /// "translated" passes that record no per-pass transaction row),
    /// counted since the last complete walk. A complete walk resets
    /// it; while it is nonzero the terminal view names it.
    walk_incomplete_passes: u64,
    /// Last valid scan-progress summary while the carried bundle is out
    /// with the worker: the completed pass stashes it as it takes the
    /// bundle back, and collecting the next job stashes the same
    /// summary as the bundle leaves. The live terminal gap reads this
    /// (never the moved bundle), so progress stays named across the
    /// handoff; a discarded worker keeps the last valid summary.
    last_scan_progress: Option<(usize, usize, usize)>,
    scanned_owners: BTreeSet<ProcessViewId>,
    churned_owners: BTreeSet<ProcessViewId>,
    next_window: u64,
    passes: u64,
    authority_gap_recorded: bool,
    /// The run's lifecycle-ring high-water: the maximum fill any staged
    /// drain reported. Timings telemetry only (the stage-timings pass
    /// lines), never schema.
    lifecycle_high_water_bytes: Option<u64>,
    diagnostics: Option<Recorder>,
    diagnostic_health: Option<u16>,
    diagnostic_refresh_loss: bool,
    diagnostic_native_unavailable: bool,
    /// A capture failure was staged (`inventory capture failed` gap): the
    /// pre-arm terminal cause reads `Stop` (6.13 maps errors to stop), never
    /// a deadline `ScopeEnd`. Set by `note_scope_gap` on that pinned subject.
    capture_failed: bool,
    /// Initial-attach cutover in clock ticks since boot (`/proc/uptime`,
    /// rounded up), stamped by the lane start after the initial attach.
    /// A caller whose `/proc` start time is strictly later provably
    /// spawned after the attach, so its first observed call is its seed
    /// (same rule as the semantic lane's retention cutover). `None`
    /// (unstamped, or an unreadable clock) disables the seed base,
    /// keeping base 0.
    attach_ticks: Option<u64>,
}

#[cfg(test)]
#[path = "inventory_coordinator/scoped_commit_gate_test.rs"]
pub(crate) mod scoped_commit_gate_test;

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
#[path = "inventory_coordinator/tests/successor_seed_tests.rs"]
mod successor_seed_tests;

#[cfg(test)]
#[path = "inventory_coordinator/tests/successor_seed_scope_tests.rs"]
mod successor_seed_scope_tests;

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
#[path = "inventory_coordinator/stop_diff_tests.rs"]
mod stop_diff_tests;
