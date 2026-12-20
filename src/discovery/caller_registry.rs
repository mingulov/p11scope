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
use crate::discovery::native_binding::{BindingCensus, BoundImage, UnboundReason};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::{ReservationOwner, SegmentPolicy};
use crate::process::CustodyCharge;
use crate::process::{
    PidPin, generation_dead, leader_stat_live, process_is_kthread, process_is_zombie,
    process_proven_exited, process_start_time, process_stat_pair,
};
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

/// Why one edge's usage is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnknownReason {
    /// No native usage producer runs: the scan lane alone.
    ScanOnly,
    /// The module's admission verdict is not `admitted`.
    NotAdmitted,
    /// A producer runs, but this edge's module endpoints are not attached
    /// for this caller.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C5 producers stage it.
    NotAttached,
    /// Attaching one of the module's endpoints failed.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3 facade stages it.
    AttachFailed,
    /// The caller's identity cannot be bound to native evidence.
    #[allow(dead_code)] // Task 6 C4 binder stages it.
    IdentityUnavailable,
    /// A retained cgroup filter does not prove continuous caller residency.
    ScopeMembershipUnproven,
    /// A capture capacity (named resource) ran out.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C4 stage it.
    CapacityLimited(&'static str),
    /// Evidence was lost (a global health regression demoted the edge).
    /// Shared: one regression's text is not cloned per edge.
    Loss(Arc<str>),
    /// The caller retired before any coverage reached the edge.
    RetiredBeforeCoverage,
    /// A CALLER_USE row from this caller's pid was not bound to it (often
    /// a use before its admission): the pair's only row exists, so later
    /// use leaves no row and a watch could not see it (R-C51-1). Sticky.
    UseBeforeAdmission,
    /// A CALLER_USE row from this caller's pid, provably after its
    /// admission, stayed unbound because the caller exited before the
    /// row could be matched to a live incarnation and the retained
    /// identity was ambiguous: same sticky R-C51-1 downgrade as
    /// [`Self::UseBeforeAdmission`], with honest post-admission wording.
    CallerExitedBeforeMatch,
    /// A CALLER_USE row of this caller's pid on this module is read but
    /// undecided (its lifecycle and health horizons have not arrived):
    /// the edge may have been used. Transient, never staged: the
    /// presentation overlays it while the row is pending, and the staged
    /// watch resumes once the row binds elsewhere (DR-LIVE-LABEL-LAG).
    PendingFirstUse,
    /// A CALLER_USE pair insert failed (the map was full): some pair has
    /// use but no row, so absence proves nothing for every edge without
    /// positive history. Sticky for the capture; the detail names the
    /// `PairInsertFailure` evidence. Never a zero (C7 C4).
    Uncounted(Arc<str>),
}

impl UnknownReason {
    /// Stable machine code (`entries.coverage.reason`).
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::ScanOnly => "scan_only",
            Self::NotAdmitted => "not_admitted",
            Self::NotAttached => "not_attached",
            Self::AttachFailed => "attach_failed",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::ScopeMembershipUnproven => "scope_membership_unproven",
            Self::CapacityLimited(_) => "capacity_limited",
            Self::Loss(_) => "loss",
            Self::RetiredBeforeCoverage => "retired_before_coverage",
            Self::UseBeforeAdmission => "use_before_admission",
            Self::CallerExitedBeforeMatch => "caller_exited_before_match",
            Self::PendingFirstUse => "pending_first_use",
            Self::Uncounted(_) => "uncounted",
        }
    }

    /// The reason's detail (`entries.coverage.detail`): the exhausted
    /// resource, or what was lost.
    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            Self::CapacityLimited(resource) => Some(resource),
            Self::Loss(reason) => Some(reason),
            Self::Uncounted(evidence) => Some(evidence),
            _ => None,
        }
    }

    /// Human wording for snapshots and the dashboard.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::ScanOnly => "scan only".into(),
            Self::NotAdmitted => "not admitted".into(),
            Self::NotAttached => "not attached".into(),
            Self::AttachFailed => "attach failed".into(),
            Self::IdentityUnavailable => "caller identity unavailable".into(),
            Self::ScopeMembershipUnproven => "continuous cgroup membership unproven".into(),
            Self::CapacityLimited(resource) => format!("capacity limited: {resource}"),
            Self::Loss(reason) => format!("loss: {reason}"),
            Self::RetiredBeforeCoverage => "retired before coverage".into(),
            Self::UseBeforeAdmission => "use before admission".into(),
            Self::CallerExitedBeforeMatch => "the caller exited before it could be matched".into(),
            Self::PendingFirstUse => "first use undecided".into(),
            Self::Uncounted(evidence) => format!("uncounted: {evidence}"),
        }
    }
}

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
    retired: RetiredCallers,
    modules: BTreeMap<ModuleId, ModuleRecord>,
    modules_by_key: BTreeMap<ModuleKey, ModuleId>,
    edges: BTreeMap<(CallerId, ModuleId), EdgeRecord>,
    /// Demand-admission shield: caller to the monotonic instant of its
    /// first positively observed call. A catalog whose collection
    /// started strictly before that instant carries no absence verdict
    /// for the caller (Fable 5.4). CallerIds are never reused, so the
    /// entries are permanent facts and the comparison self-expires;
    /// bounded by the caller cap like `callers`.
    demand_shield: BTreeMap<CallerId, u64>,
    gaps: Vec<RegistryGap>,
    /// Parallel to `gaps`: how many times each retained gap was recorded
    /// this run (>= 1).
    gap_repeats: Vec<u64>,
    /// Parallel to `gaps`: each retained row's verdict class.
    gap_classes: Vec<GapClass>,
    /// Distinct typed notes past the gap bound: counted apart from
    /// `gaps_suppressed`, because a suppressed note records no loss.
    notes_suppressed: u64,
    /// Retained gap -> its index in `gaps`: the run-wide dedupe key.
    gap_index: HashMap<RegistryGap, usize>,
    /// Distinct gaps already counted as suppressed (bounded by
    /// `MAX_SUPPRESSED_GAP_MEMORY`), so a suppressed gap that recurs every
    /// pass is counted once. Each fingerprint remembers whether it was
    /// suppressed as a loss: the memory is keyed by identity alone, so a
    /// repeat with the other class would count in neither counter, and
    /// debug builds assert no identity is ever suppressed as both a
    /// note and a loss (no such identity exists today).
    suppressed_seen: HashMap<u64, bool>,
    /// Randomly keyed, so a target cannot steer fingerprint collisions.
    suppressed_hasher: std::hash::RandomState,
    gaps_suppressed: u64,
    /// Settled-aggregate accumulators (shed disclosures by
    /// (subject, note-kind), unrouted sheds by (subject, bindings),
    /// the lane-wide exhaustion condition, demoted placements by
    /// (module, subject), the degraded INFO lane): filings, drains,
    /// placements and receipts sum here across the run and the
    /// settle disclosure retains one immutable row per entry.
    /// Nothing retains mid-run, so a published aggregate row is never
    /// rewritten. Bounded by distinct keys (three shed subjects, two
    /// unrouted subjects, one exhaustion condition, few modules, one
    /// lane condition).
    unrouted_aggregates: BTreeMap<(String, usize), UnroutedAggregate>,
    /// Shed-disclosure aggregates by (subject, note-kind): repeated
    /// per-stage filings sum here across the run and the settle
    /// disclosure retains one immutable row per key instead of one
    /// row per stage against `--max-gaps`. Nothing retains mid-run,
    /// so a published aggregate row is never rewritten. Key order
    /// (BTreeMap) keeps the disclosure order deterministic.
    shed_aggregates: BTreeMap<(String, Option<NoteKind>), ShedAggregate>,
    /// Terminal INFO aggregates retained: counted separately from
    /// ordinary gaps, so either stage order preserves both budgets —
    /// early aggregates never consume the shared stop-time reserve a
    /// late ordinary diagnostic needs, and ordinary rows never consume
    /// the dedicated aggregate headroom.
    terminal_aggregate_retained: usize,
    /// The one lane-wide exhaustion aggregate, if any staging filed
    /// it yet.
    exhaustion_aggregate: Option<ExhaustionAggregate>,
    /// Aggregated demoted-placement markers by (module, subject):
    /// repeated placements sum here instead of one row per caller.
    /// Bounded by distinct (module, subject) pairs (few modules,
    /// one subject).
    demoted_placed_aggregates: BTreeMap<(ModuleKey, &'static str), DemotedPlacedAggregate>,
    /// Aggregated unproven-seed exclusions by (module, subject):
    /// repeated weak-evidence single-call exclusions sum here instead
    /// of one row per caller. Bounded by distinct (module, subject)
    /// pairs (few modules, one subject).
    unproven_seed_excluded_aggregates: BTreeMap<(ModuleKey, &'static str), UnprovenSeedAggregate>,
    /// The degraded INFO lane's settled state, if any receipt
    /// filed it yet.
    info_lane_pending: Option<InfoLanePending>,
    /// Terminal/stop-time phase: set once the lane stops. Gaps staged
    /// from now on carry the terminal flag and may use the headroom
    /// above the bound; gaps staged before it keep the plain bound
    /// even when their publication lands after the flip.
    terminal_phase: bool,
    staged: Vec<Mutation>,
    /// One retained phase over the existing staging vector, never a second
    /// queue. New staged inputs belong to the next publication.
    joint_publication: Option<AppliedJointPublication>,
    /// Feeds that staged calls since the last publish (per-quantum
    /// touched set for scoped watchdog recovery): a running re-arm
    /// disposes exactly these feeds' staged queues and records them
    /// as the stuck session, keeping every other feed bit-identical.
    /// Bounded by the retained instance cap; cleared at each publish
    /// and consumed (taken) by the re-arm. A latch blocks the next
    /// demand until re-arm or hold, so no stale read is possible.
    quantum_touched_feeds: BTreeSet<instance_input::RegistryInstanceId>,
    /// Clean passes published since the last stuck-session abandon
    /// (the reseed health gate): every running re-arm discard trips
    /// it to zero, each publish-complete ticks it up, saturating at
    /// the health window. A reseed arms only at the cap; first-time
    /// arms never consult it. Starts healthy: a capture with no
    /// abandon yet has nothing to wait out.
    passes_since_session_abandon: u32,
    /// Why an edge no producer covered reads unknown: `ScanOnly` until a
    /// native usage producer runs (Task 6 C5 sets `NotAttached`).
    uncovered_reason: UnknownReason,
    /// Detection instant of the last global health regression: a new
    /// watch interval never starts before it.
    last_health_regression_ns: Option<u64>,
    /// The producer stopped: every watch ended here and none starts.
    watches_ended_ns: Option<u64>,
    /// The capture scope went unproven (lifecycle evidence or scope
    /// custody lost): bound-pair growth stages nothing more (pending
    /// first-sight installs still land, now `lossy`), so every counted
    /// column is a lower bound — set by `NoteCountedLoss`, sticky for
    /// the capture, and honored by every later counted install and
    /// `Counted` note, including edges born after the loss.
    counted_loss: bool,
    /// The sticky counted loss is (so far) a clean PID-target exit
    /// only: set by `NoteCountedPidExit` when no loss of any kind came
    /// before, cleared by any generic loss (counted, refresh, or
    /// semantic). Honored alongside `counted_loss` for later installs.
    counted_clean_exit: bool,
    /// A generic counted loss (counted, refresh, or semantic) was ever
    /// staged. Refresh and semantic losses leave `counted_loss` alone
    /// (their scope is existing edges, not later installs), but they
    /// still void any exit-only claim, past and future.
    counted_generic_loss: bool,
    /// Coverage-note gaps already recorded, once per (caller, module,
    /// subject); bounded by the gap retention bound (past it the gap
    /// list is full and further gaps only count as suppressed).
    coverage_gap_memo: BTreeSet<(CallerId, ModuleKey, &'static str)>,
    /// Module-level witness gaps already recorded, once per (module,
    /// subject); bounded like `coverage_gap_memo`.
    witness_gap_memo: BTreeSet<(ModuleKey, &'static str)>,
    /// The native binder's latest census (published with the batch).
    witness_census: BindingCensus,
    /// Where decided witness rows went (published with the batch).
    witness_placement: WitnessPlacement,
    /// Bounds for unidentified caller-image sets (slice 1, LIM-1).
    /// `pub(crate)` so tests shrink them; production keeps defaults.
    pub(crate) unbound_image_limits: UnboundImageLimits,
    /// Run-wide distinct unidentified caller images (slice 1): the
    /// union of committed single-module inserts, each with its
    /// historical host pid (Part C). Cookies never publish: only
    /// the count, the saturation flag, and the host-pid list reach
    /// output. Every publish folds images past
    /// [`UNBOUND_RETAINED_MAX`] (oldest first) into the exact
    /// per-exe aggregates below, so this stays bounded while totals
    /// stay exact.
    unidentified_images: HashMap<DomainCookie, UnboundPid>,
    /// The run-wide image set hit its bound: the published count is a
    /// lower bound. Sticky.
    unidentified_images_saturated: bool,
    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating. Sticky.
    unidentified_pids_dropped: u64,
    /// Folded run-wide images past the retention bound: exact
    /// per-(domain, exe) aggregates. Bounded by
    /// [`UNBOUND_FOLD_GROUPS_MAX`]; past it further groups fold into
    /// the counted overflow below.
    unidentified_folded: HashMap<UnboundFoldKey, UnboundExeGroup>,
    /// Folded images whose exe group found no bucket past the group
    /// bound: counted, never named.
    unidentified_fold_overflow_images: u64,
    /// Their folded `calls_at_least` sum: counted with the images.
    unidentified_fold_overflow_calls: u64,
    /// Exact folded image total (buckets plus overflow): with the
    /// retained map length this sums the published total in O(1).
    /// Monotonic: folds never leave the aggregate.
    unidentified_folded_total: u64,
    /// Recently-folded run-wide cookies with the fold key each image
    /// folded under (its bucket, or the overflowed group when no
    /// bucket fit): the bounded re-witness index. Disjoint from the
    /// retained map (folding removes from retained before recording
    /// here, and a ring cookie never re-inserts as new). Bounded by
    /// [`UNBOUND_FOLD_RING_MAX`], FIFO-evicted via the order queue.
    unidentified_fold_ring: HashMap<DomainCookie, UnboundFoldKey>,
    /// Fold order of the ring above, oldest first: eviction order.
    unidentified_fold_ring_order: VecDeque<DomainCookie>,
    /// Distinct folded mechanism rows across all per-module departed
    /// aggregates: the run-wide [`MAX_FOLDED_MECHANISMS_GLOBAL`]
    /// budget. Monotonic: folds never leave the aggregate.
    folded_mechs_global: usize,
    /// Folded caller identities across all per-module departed sets:
    /// the run-wide identity budget (mirroring
    /// [`DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL`]). Monotonic.
    folded_identities_global: usize,
    /// Folded instance join keys across all per-module departed sets:
    /// the run-wide [`MAX_FOLDED_INSTANCES_GLOBAL`] budget. Monotonic.
    folded_instances_global: usize,
    /// Pending-count placements the last publication decided, in apply
    /// order (P3): drained by the coordinator after each publish.
    pending_count_decisions: Vec<PendingCountDecision>,
    /// Demoted growth staged per edge this publication (round 4,
    /// re-place): cleared at every `publish`.
    demoted_place_growth: HashMap<(CallerId, ModuleId), DemotedGrowth>,
    facts_revision: u64,
    published_revision: u64,
    endpoints_total: usize,
    callers_refused: u64,
    /// Late mapping evidence refused because its caller incarnation
    /// retired, even after its exact range tombstone took over from the
    /// per-caller entry (monotonic, saturating).
    retired_mapping_refusals: u64,
    modules_refused: u64,
    edges_refused: u64,
    endpoints_refused: u64,
    /// Live edges with materialized semantic state. The departed fold
    /// releases it (dropping the reducer refunds its resource charges),
    /// so freed budget admits new materializations; the folded claims
    /// survive in the departed aggregate.
    semantic_occupied: usize,
    /// Semantic keys refused: materializations past
    /// `max_semantic_states` plus per-edge keys past the S1 bounds.
    semantic_refused: u64,
    /// Installed Joint feed receipts by instance key (guarded H9
    /// path): consumed once at registration; empty in production
    /// (no live grants), so every feed stays S1Only. Bounded by the
    /// instance limit.
    joint_grants: HashMap<instance_input::InstanceKey, instance_input::PendingJointGrant>,
    /// Keys of origin-carrying grants (a subset of `joint_grants`,
    /// batch-bounded: origins enter only beside their staged row
    /// and leave at the same publish's validation). Validation and
    /// the registration plan walk this set instead of the map.
    origin_grant_keys: HashSet<instance_input::InstanceKey>,
    /// Validation epoch: incremented once per grant validation;
    /// a grant's application mark counts only when its epoch is
    /// current (stale marks read as absent without a clear walk).
    validate_epoch: u64,
    /// Pending grants by (image cookie, image exec, router) (D3):
    /// the re-offer eviction probe blocks on any mid-flight birth
    /// for the image+routers, so it probes these counts instead of
    /// scanning `joint_grants`. Maintained with the map at every
    /// insert, remove and validate-retain (which rebuilds).
    grant_by_image_router: HashMap<(u64, u64, crate::discovery::instances::InstanceId), usize>,
    joint_grant_allocation: instance_input::JointGrantTableAllocation,
    // The map and copied-key wrappers drop before retained bucket storage.
    joint_grant_storage: Option<crate::semantics_edge::resources::ResourceLease>,
    /// Capture-wide key-use reducer (guarded H9 path): once Joint
    /// accounting starts, S1Only siblings and later terminals keep
    /// contributing facts for the rest of the capture.
    joint_keyuse: crate::semantics_key_use::KeyUseReducer,
    /// Prospective-association fallback ledger (N1c): ledger-less
    /// publications charge their key-use opens here; ledger-bearing
    /// publications use the supplied shared owner. Each association
    /// returns its ticket to the owner which minted it.
    assoc_fallback: crate::semantics_objects::journal::StagingLedger,
    /// Resumable stranded staged disposal across retained feeds, held
    /// while the void machine defers collection and gap disclosure.
    staged_disposal: Option<instance_input::StagedDisposalCursor>,
    /// Test-only disposal feed-visit counter: every budgeted
    /// next-feed lookup in [`Self::poll_staged_disposal`]. Incremented
    /// at the actual lookup so per-poll `reads <= spent` assertions
    /// observe real reads.
    #[cfg(test)]
    test_disposal_reads: std::cell::Cell<usize>,
    /// Test-only registry visit meter: rows examined by
    /// registry-map iterations (grants, queues, staging, gaps,
    /// aggregates) on any path. Short-circuit scans bump the
    /// collection length (an upper bound); the visit twins
    /// (`jut_meter`) pose full walks so the bound reads exact.
    /// Never authority; production builds compile it out.
    #[cfg(test)]
    test_registry_visits: std::cell::Cell<usize>,
    /// Current Joint-mode feeds; feeds may permanently fall back.
    joint_feeds: usize,
    /// Capture-lifetime accounting latch, set by a true Joint
    /// registration. Independent of object publication authority:
    /// ordered fallback can create opens before any seal arrives.
    joint_accounting: bool,
    /// Last H8 projection retained at seal/failure delivery: capture
    /// commits from it; `None` names `bootstrap_unavailable`.
    key_projection: Option<crate::semantics_objects::ObjectProjection>,
    /// Joint calls reduced S1Only-direct for lack of H8 staging
    /// (no ledger supplied, or the shared ledger refused): S1
    /// preserved, Joint evidence absent for those calls.
    joint_direct_fallback: u64,
    /// Images whose Joint feeds a fenced void just ended, queued for
    /// one reseed birth each: the Joint machine drains this to re-arm
    /// their router retries, so the next continued observation offers
    /// a fresh birth at/above the fence. Take-failure fallbacks
    /// queue here too (see `joint_take_reseed_spent`). Bounded;
    /// beyond the cap the feed stays S1Only with its deferred gap
    /// (no silent recovery).
    /// Each entry is a work item: the image plus its resume cursor,
    /// so the Births tail processes a bounded slice per pass and a
    /// partly processed image resumes at the front.
    joint_reseed_queue: VecDeque<instance_input::ReseedWork>,
    /// Membership mirror of the reseed queue, keyed by
    /// (task_cookie, exec_id) with the number of queued work items
    /// for that image: the queue keeps pop order while duplicate
    /// checks probe here instead of scanning the queue.
    joint_reseed_queued: HashMap<(u64, u64), u32>,
    /// Live (mapped, uncertain) edge counts per module,
    /// maintained at every edge insert, mapping transition and
    /// remove: module currency reads these instead of scanning
    /// all edges per touched module.
    module_mapping_counts: HashMap<ModuleId, (u32, u32)>,
    /// Publication-pass clock for the per-edge rose marks: each
    /// publication advances it once, expiring every stale mark
    /// without a clearing sweep.
    entry_pass: u64,
    /// Births-phase tick work queue: feeds whose state a tick could
    /// change ([`needs_tick`]), in kindling order. Kindling
    /// transitions (staged push, cooldown arm, stuck pass, disposal)
    /// push through [`note_tick_dirty`]; each Births pass drains at
    /// most 64 entries, and a tick that proves boring drops the feed
    /// until the next kindling. `tick_queued` dedupes membership so
    /// a flood of kindlings cannot queue one feed twice. Replaces
    /// the per-pass registry tick scan.
    ///
    /// [`needs_tick`]: crate::semantics_key_use::JointStaging::needs_tick
    /// [`note_tick_dirty`]: CallerRegistry::note_tick_dirty
    tick_queue: VecDeque<instance_input::RegistryInstanceId>,
    tick_queued: HashSet<instance_input::RegistryInstanceId>,
    /// Feeds with pending ledger releases (dedupe set beside it):
    /// every mutation that can pend a release kindles its feed,
    /// and the release flush drains the queue instead of walking
    /// all feeds. Bounded by staged-plus-stride volume per pass.
    release_queue: VecDeque<instance_input::RegistryInstanceId>,
    release_queued: HashSet<instance_input::RegistryInstanceId>,
    /// Min first-seen per (caller, module) pair over retained
    /// instances, with the dirty pairs awaiting coverage
    /// reconciliation. Maintained at instance insert/fold and at
    /// edge entry/coverage writes; the reconcile drains the dirty
    /// set instead of walking all instances per publish.
    instance_first_observed: BTreeMap<(CallerId, ModuleId), u64>,
    dirty_observe_pairs: BTreeSet<(CallerId, ModuleId)>,
    /// Feeds awaiting a reseed birth ([`reseed_eligible`] or
    /// [`reseed_doomed_awaiting`]), in kindling order. Maintained
    /// by [`sync_reseed_membership`] at every segment/staging
    /// transition plus a refresh on each tick-drain visit; each
    /// Births pass pops at most 64 entries, re-verifies the arms,
    /// queues one image per surviving feed, and re-queues the
    /// survivor (like the old scan, still-awaiting feeds re-offer
    /// every pass until a birth applies). FIFO order is fair
    /// round-robin: every entry reaches the front. Stale entries
    /// (retired feeds, applied births, closed arms) drop at
    /// pop-verify. `reseed_queued` dedupes membership. Replaces
    /// the per-pass registry reseed scan.
    ///
    /// [`reseed_eligible`]: crate::semantics_key_use::JointStaging::reseed_eligible
    /// [`reseed_doomed_awaiting`]: crate::semantics_key_use::JointStaging::reseed_doomed_awaiting
    /// [`sync_reseed_membership`]: CallerRegistry::sync_reseed_membership
    reseed_queue: VecDeque<instance_input::RegistryInstanceId>,
    reseed_queued: HashSet<instance_input::RegistryInstanceId>,
    /// Take-failure reseeds spent per image (task cookie, exec id):
    /// an unfenced take-failure fallback queues one reseed birth so
    /// the session recovers, but a persistently failing truth must
    /// not reseed forever. Fenced voids do not spend this budget
    /// (each void already required Joint progress to void).
    joint_take_reseed_spent: BTreeMap<(u64, u64), u8>,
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

impl CallerRegistry {
    /// Publish one gap generated while applying: it carries the live
    /// phase (staged gaps carry their flag captured at stage time).
    fn push_gap(&mut self, gap: RegistryGap) {
        let terminal = self.terminal_phase;
        self.push_gap_as(gap, terminal, false);
    }

    /// Publish one gap once per run. Identity is every published field
    /// (caller, module, pid, subject, reason, budget); gaps carry no
    /// time or pass-specific field, so none is excluded. A repeat of a
    /// retained gap bumps its `repeats` and consumes no `--max-gaps`
    /// budget; only a distinct gap past the bound is suppressed, and each
    /// distinct suppressed gap counts once. Suppressed gaps are
    /// remembered up to `MAX_SUPPRESSED_GAP_MEMORY` as 64-bit keyed-hash
    /// fingerprints of the identity fields (a collision, odds about
    /// 2^-40 at the bound, would under-count one gap); past that, a
    /// recurrence of an unremembered suppressed gap counts again (the
    /// counter then over-counts, never under-counts). In-run gaps keep
    /// the full `max_gaps` bound; terminal gaps (staged after
    /// `enter_terminal_phase`) may use [`TERMINAL_GAP_RESERVE`] headroom
    /// rows above it, so a per-drain flood can never crowd out the
    /// stop-time disclosures. Terminal INFO aggregates use a separate
    /// [`TERMINAL_AGGREGATE_HEADROOM`] count above the shared reserve,
    /// so either stage order preserves both budgets.
    fn push_gap_as(&mut self, gap: RegistryGap, terminal: bool, aggregate: bool) {
        self.push_gap_classified(gap, terminal, aggregate, GapClass::Loss);
    }

    /// [`Self::push_gap_as`] for `repeats` occurrences staged at once:
    /// a retained row's repeat count grows by exactly `repeats`; a
    /// suppressed identity counts once, like any suppressed row.
    fn push_gap_repeated(
        &mut self,
        gap: RegistryGap,
        terminal: bool,
        aggregate: bool,
        repeats: u64,
    ) {
        if repeats <= 1 {
            self.push_gap_as(gap, terminal, aggregate);
            return;
        }
        self.push_gap_as(gap.clone(), terminal, aggregate);
        if let Some(&index) = self.gap_index.get(&gap) {
            self.gap_repeats[index] = self.gap_repeats[index].saturating_add(repeats - 1);
        }
    }

    /// [`Self::push_gap_as`] with the row's verdict class. A repeat
    /// re-raises the class: a loss recording of a row that resolved to a
    /// note (or a note recording of a cleared row) returns it to the
    /// incoming class, so a recurring condition is never hidden by an
    /// earlier resolution. A note never lowers a loss row. A distinct
    /// note past the bound counts in `notes_suppressed`, never in
    /// `gaps_suppressed`.
    fn push_gap_classified(
        &mut self,
        gap: RegistryGap,
        terminal: bool,
        aggregate: bool,
        class: GapClass,
    ) {
        if let Some(&index) = self.gap_index.get(&gap) {
            self.gap_repeats[index] = self.gap_repeats[index].saturating_add(1);
            let held = self.gap_classes[index];
            self.gap_classes[index] = match (held, class) {
                (_, GapClass::Loss) => GapClass::Loss,
                (GapClass::Cleared, note) => note,
                (held, _) => held,
            };
            return;
        }
        // Separate budgets: aggregates use only the dedicated
        // headroom count, ordinary rows use only the ordinary count
        // (total rows minus aggregates). Either stage order preserves
        // both: early aggregates never shrink the shared reserve, and
        // a filled shared reserve never shrinks the aggregate slots.
        let ordinary_retained = self
            .gaps
            .len()
            .saturating_sub(self.terminal_aggregate_retained);
        let retain = if aggregate && terminal {
            self.terminal_aggregate_retained < TERMINAL_AGGREGATE_HEADROOM
        } else if terminal {
            ordinary_retained < self.limits.max_gaps.saturating_add(TERMINAL_GAP_RESERVE)
        } else {
            ordinary_retained < self.limits.max_gaps
        };
        if !retain {
            let fingerprint = self.suppressed_hasher.hash_one(&gap);
            let is_loss = class == GapClass::Loss;
            if let Some(&was_loss) = self.suppressed_seen.get(&fingerprint) {
                debug_assert_eq!(
                    was_loss, is_loss,
                    "a gap identity suppressed as both a note and a loss counts in neither \
                     counter: {gap:?}"
                );
                return;
            }
            if is_loss {
                self.gaps_suppressed = self.gaps_suppressed.saturating_add(1);
            } else {
                self.notes_suppressed = self.notes_suppressed.saturating_add(1);
            }
            if self.suppressed_seen.len() < MAX_SUPPRESSED_GAP_MEMORY {
                self.suppressed_seen.insert(fingerprint, is_loss);
            }
            return;
        }
        self.gap_index.insert(gap.clone(), self.gaps.len());
        self.gaps.push(gap);
        self.gap_repeats.push(1);
        self.gap_classes.push(class);
        if aggregate && terminal {
            self.terminal_aggregate_retained = self.terminal_aggregate_retained.saturating_add(1);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
